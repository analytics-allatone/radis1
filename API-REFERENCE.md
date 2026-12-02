# RADIS API reference — v9.30.0

**1034 endpoints** across 66 modules.
Generated from the running FastAPI application (`python tools/api-reference.py`), so it matches the server exactly.

## How the platform works

```
endpoint agent ──MQTT──▶ Mosquitto broker ──▶ ingest bot (src/bots/mqtt_consumer.py)
                                                  │  writes events to PostgreSQL/TimescaleDB
                                                  │  runs the detection rules on every batch
                                                  ▼
                                     FastAPI (src/api/v1) ◀──▶ React console (frontend/)
WAF gateway (nginx+ModSecurity) ◀──HTTPS, gateway token──▶ FastAPI (policy bundle, events, APM timing)
```

1. **Agent → MQTT.** Each agent has its own broker account (created at enrollment) and may only publish to `agent/events/<name>` and `agent/response/<name>` and subscribe to `server/command/<name>`. It sends collector events (process, file, network, auth, USB, resource), component health (databases, web and app servers), APM timing samples, AI-policy block reports and `ai_policy_request` on connect.
2. **Ingest bot.** `mqtt_background_consumer` batches events per agent, inserts them by category (`CATEGORIES_TABLE_MAPPING` in `src/db/db.py`), marks the agent online, hands each batch to the AI-flow classifier and to the real-time detection engine, and answers `ai_policy_request` by pushing the workstation's effective policy.
3. **Commands.** The API sends commands to an agent with `mqtt_request` (`utils/mqtt_utils.py`): status pings every `AGENT_STATUS_POLL_SECONDS`, `list_services`, start/stop/pause of inspectors, `ai_policy`, `apm_explain`. Each waits at most `AGENT_COMMAND_TIMEOUT` seconds.
4. **API → console.** Every router below is mounted under `/api/v1`; everything except Auth, enrollment and the gateway link requires a bearer token from `/login`. Responses are `{status, message, data}`.

### Detection rules (src/detections/engine.py)

| Rule | Severity | What it detects |
|---|---|---|
| `AUTH-BRUTE-FORCE` | 4 | N or more failed logins for the same account (or from the same source) within the window. |
| `AUTH-BRUTE-FORCE-SUCCESS` | 5 | A successful login for an account that just had a burst of failures — the attack likely worked. |
| `PHISH-LURE-DOMAIN` | 3 | A host resolved a lure-looking domain: credential wording, punycode, high-abuse TLD, userinfo tricks. |
| `PHISH-OFFICE-SPAWN` | 5 | Word/Excel/PowerPoint/Outlook started PowerShell, cmd, wscript, mshta or rundll32 — the classic malicious-attachment chain. |
| `RESOURCE-CPU-SPIKE` | 3 | CPU far above the host's own recent baseline (z-score and absolute jump), e.g. crypto-mining or a runaway process. |
| `RESOURCE-CPU-DROP` | 3 | CPU far below baseline — a workload that stopped, a service killed, or a host gone idle unexpectedly. |
| `RESOURCE-MEM-SPIKE` | 3 | Memory far above the host's recent baseline. |
| `RESOURCE-DISK-FULL` | 4 | A disk above the fill threshold — outages and log-loss follow. |
| `EMAIL-PHISH` | 4 | A message scored as phishing: credential lure, malicious link, lookalike or spoofed sender. |
| `EMAIL-MALWARE` | 5 | Executable, script, double-extension or content-filter-detected malware attached to an email. |
| `EMAIL-SPOOF` | 4 | Mail claiming to be from our own domain that fails SPF/DMARC, display-name spoofing, or a lookalike sender domain. |
| `EMAIL-BEC` | 5 | Payment or bank-detail change / urgent-request wording combined with a reply-to mismatch, spoofed or new sender. |
| `AV-DETECTION` | 4 | A connected antivirus / EDR (Defender, CrowdStrike, Trend Micro, Sophos, Kaspersky, ESET) detected a threat on a host; one alert per host and file hash within the window. |
| `AGENT-UPDATE-FAILED` | 3 | An agent upgrade batch finished with agents that failed to update or were rolled back by the update helper; the batch page shows the helper log per agent. |
| `APM-LATENCY-SPIKE` | 3 | p95 response time of a site over the window is several times its own baseline and above an absolute floor. |
| `APM-SLOW-QUERY` | 3 | A statement's mean execution time over the window exceeds the threshold (pg_stat_statements, performance_schema, V$SQLSTATS, MongoDB profiler). |
| `APM-ERROR-RATE` | 4 | Share of 5xx responses of a site over the window is above the threshold. |
| `DB-REPLICATION-LAG` | 3 | The standby of a DR pair applies redo / WAL / relay log later than the pair's lag threshold (lag_crit_s of the pair; min_seconds is a floor for pairs without one). |
| `DB-REPLICATION-BROKEN` | 4 | Apply stopped (MRP / SQL thread / WAL receiver down), an archive or GTID gap, a destination error, or no sample from a side of a DR pair for longer than stale_minutes. |
| `DB-ROLE-CHANGE` | 4 | An instance of a DR pair reports a different role than in its previous sample. |
| `WAF-GATEWAY-DOWN` | 4 | A WAF gateway node has not contacted RADIS for the configured minutes: it is down, cannot reach RADIS, or its agent stopped. In an HA group the other nodes keep serving. |
| `WAF-GATEWAY-SYNC` | 3 | A WAF gateway rejects or cannot fetch its configuration (nginx -t output in WAF → Logs), or still runs an older configuration several minutes after a new one was served. |
| `WAF-SCALE-UP` | 3 | A WAF gateway group exceeded a load threshold set under WAF → Admin (requests/s, CPU, memory, connections, latency p95 or 5xx rate) for the whole sustain window. Add a node from WAF → Admin: Automatic in Oracle Cloud (or automatically when automatic node creation is on for the group) or the one-line installer on any server. |
| `WAF-SITE-NOT-LIVE` | 4 | A protected site has not been served by any online WAF gateway it is assigned to — or only over HTTP although TLS is on — for the configured minutes: visitors get an error or an unprotected path although the console lists the site. The alert names the gateways and why (offline and running an older configuration, configuration not applied, left out of the bundle, no certificate). One alert per site per window. |
| `THREAT-INTEL-MATCH` | 4 | An event's address, domain, URL or file hash is a known malicious / suspicious indicator (Google Threat Intelligence, Safe Browsing or a public feed) — seen, not blocked. |
| `THREAT-INTEL-BLOCK` | 5 | Automatic blocking put a known-bad indicator on the block lists (blocklist / WAF / software / email). |
| `THREAT-POLICY-MATCH` | 4 | A custom rule on /app/threat → Policies matched an event (or a windowed count) and ran its actions. |
| `PATCH-OVERDUE` | 4 | An endpoint has security updates pending beyond the patch SLA (Compliance → Patches → Policy: critical 7 days, important 30 days by default; an update against an actively exploited CVE counts as critical; excepted updates are left out). From the patch inventory the agent sends every 6 h. The alert lists the oldest items; Compliance → Patches shows the full list and can trigger a fresh scan. |
| `PATCH-REBOOT-PENDING` | 3 | An endpoint has been waiting for a reboot (Windows update flags, newer kernel installed than running, needs-restarting) for more than the configured days: installed fixes are not effective yet. |
| `OS-COMPLIANCE-DROP` | 3 | An endpoint's OS benchmark score (Compliance → OS compliance) is below the minimum, or fell by the configured points since the previous judgement — a hardening setting was switched off. |
| `VPN-DOWN` | 4 | An auto-connect VPN connection (Administration → VPN connections) has been down for the configured minutes: everything behind it (databases, devices, servers in the LAN) is unreachable from RADIS. The alert names the connection, the sidecar's last error and what to change. One alert per connection per window. |
| `VPN-PEER-DOWN` | 3 | An agent enrolled through the remote-access VPN (Administration → VPN → Remote access) is online but its tunnel peer has not handshaked for the configured minutes: the agent reaches RADIS outside the tunnel (public ports) or the tunnel dropped and the agent fell back. One alert per agent per window. |
| `AD-PRIV-GROUP-CHANGE` | 5 | A member was added to or removed from Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account / Backup / Server / Print Operators, DnsAdmins, Group Policy Creator Owners or Key Admins (events 4728/4729/4732/4733/4756/4757, matched by the group's RID). |
| `AD-NEW-ADMIN` | 5 | The directory snapshot shows a privileged group with a member that was not there at the previous snapshot — raised even when the Security log missed the change (audit policy off, log cleared). |
| `AD-PASSWORD-SPRAY` | 4 | One source IP produced Kerberos pre-authentication / NTLM failures (4771, 4776) for N or more different accounts inside the window. |
| `AD-BRUTE-FORCE` | 4 | N or more Kerberos / NTLM failures for the same account inside the window (4771 bad password, 4776 failures). |
| `AD-LOCKOUT-BURST` | 4 | N or more accounts locked out (4740) in the domain inside the window — a spray, a misconfigured service, or a scripted attack. |
| `AD-KERBEROS-PREAUTH-BURST` | 3 | N or more 4771 pre-authentication failures from one source inside the window (AS-REP probing, wrong credentials in a loop). |
| `AD-REPLICATION-FAIL` | 4 | A replication partner reports consecutive failures, the last successful replication is older than N hours, or dcdiag reports a failed test on the DC the agent runs on. |
| `AD-GPO-CHANGE` | 3 | A groupPolicyContainer was modified, created or deleted (5136/5137/5141 — needs the Directory Service Changes subcategory), or a GPO's modification time moved between two snapshots. |
| `AD-STALE-PRIVILEGED` | 3 | Privileged accounts that did not log on for 90 days, or whose password is older than a year — still enabled. One alert per domain per day. |
| `AD-DCSYNC` | 5 | An account that is not a domain controller used DS-Replication-Get-Changes(-All) on the domain object (4662) — credential dumping. |
| `AD-AUDIT-TAMPER` | 5 | The Security log was cleared (1102), an audit subcategory was switched off (4719) or the DSRM administrator password was set (4794). |
| `PAM-CONFIG-CHANGE` | 3 | A file under /etc/pam.d, /etc/security, /etc/login.defs or /etc/sudoers(.d) changed on a Linux host; the alert carries the files and the new weak settings the agent found in them. |
| `PAM-SUDOERS-CHANGE` | 4 | A sudoers grant appeared (critical when NOPASSWD) or a user was added to wheel / sudo / admin. |
| `PAM-SSH-KEY-ADDED` | 3 | A key appeared in a user's authorized_keys that was not in the previous snapshot (root: high). |
| `PAM-UID0-ADDED` | 5 | An account other than root with UID 0 was created or found. |
| `PAM-ROOT-NEW-SOURCE` | 4 | root logged in over sshd / console from an IP that had not logged in as root on this host in the last N days. |
| `PAM-BRUTE-FORCE` | 4 | N or more authentication failures for one facility (sshd, sudo, su, login, vsftpd, cockpit …) from one source inside the window. |
| `PAM-OFFHOURS-ADMIN` | 3 | sudo / su to root or a root login between end_hour and start_hour (local time of `timezone`) or at the weekend when weekends_off is on. |
| `ENTRA-RISKY-SIGNIN` | 4 | A sign-in Microsoft Entra ID Protection rated medium or high risk, or a user at risk (riskState atRisk / confirmedCompromised). |
| `ENTRA-IMPOSSIBLE-TRAVEL` | 4 | Graph reported an impossibleTravel / unlikelyTravel risk detection (riskEventTypes_v2 on the sign-in or identityProtection/riskDetections). |
| `ENTRA-LEGACY-AUTH` | 3 | A successful sign-in with a legacy protocol (IMAP, POP, SMTP, MAPI, Exchange ActiveSync, Authenticated SMTP, 'Other clients') that bypasses MFA — block it with a Conditional Access policy. |
| `ENTRA-NEW-GLOBAL-ADMIN` | 5 | A member joined Global Administrator (or Privileged Role / Security Administrator) since the previous sync, or the audit log shows 'Add member to role' for one of them. |
| `ENTRA-CA-POLICY-CHANGE` | 4 | A Conditional Access policy was added, updated or deleted (directory audit category Policy, or a changed policy between two syncs). |
| `CLOUD-RESOURCE-DOWN` | 4 | A compute instance changed from running to stopped / terminated and no audit event (stop, terminate, reboot by someone) explains it within the window. |
| `CLOUD-CPU-HIGH` | 3 | An instance or managed database averaged at or above the CPU threshold for the given minutes. |
| `CLOUD-DISK-FULL` | 4 | A managed database's storage is above the threshold or its free space is below the minimum. |
| `CLOUD-SECURITY-GROUP-OPEN` | 4 | A security group / security list / NSG / firewall allows 0.0.0.0/0 on a sensitive port (SSH, RDP, database ports, Redis, MongoDB, SMB …). |
| `CLOUD-AUDIT-SENSITIVE` | 3 | IAM user / group / policy / key changes, instance termination, security-rule or bucket-policy changes, audit-trail changes in the provider's audit log. |
| `CLOUD-COST-SPIKE` | 3 | Yesterday's cost of an account × service grew by more than pct % and amount against its 7-day average. Overrides per account / service / tag on the Cost tab. |
| `CLOUD-SYNC-FAILED` | 3 | A monitored cloud account has not synced successfully for the given minutes (credentials, permissions, throttling or network). |
| `CLOUD-DB-REPLICA-LAG` | 4 | Replica / Data Guard / geo-replica lag of a managed database is at or above the threshold. |
| `CLOUD-DB-STORAGE` | 3 | Storage above the threshold, or the free-space forecast reaches 100% in fewer than the given days. |
| `CLOUD-DB-CONNECTIONS` | 3 | Connections at or above the given percentage of the engine's limit. |
| `CLOUD-DB-BACKUP-MISSED` | 3 | The last successful automatic backup is older than the schedule allows. |
| `CLOUD-DB-FAILOVER` | 3 | A failover, role change, switchover or maintenance restart event for a managed database. |
| `CLOUD-LB-UNHEALTHY` | 3 | Unhealthy backends or a 5xx rate at or above the threshold. |
| `CLOUD-QUEUE-BACKLOG` | 3 | Queue depth or oldest message age over the threshold, or dead-letter messages present. |
| `CLOUD-FUNCTION-ERRORS` | 3 | Error rate, throttles or duration of a serverless function over the threshold. |
| `CLOUD-K8S-PODS` | 3 | Pods crash-looping or pending at or above the count, or nodes not ready. |
| `CLOUD-FLOW-UNEXPECTED` | 3 | A resource sent traffic to a destination it has never talked to (flow logs); the detail carries the threat database verdict of the destination. |
| `CLOUD-CAPACITY-FORECAST` | 2 | A trend fit projects a limit (daily peak CPU 80%, object storage quota, database storage 100%) in fewer than the given days. |
| `DASHBOARD-THRESHOLD` | 3 | A dashboard panel's threshold held for the configured minutes (Dashboards → panel editor → Alert from this panel). One entry per panel in params.panels. |
| `WLS-SERVER-DOWN` | 5 | The monitored WebLogic server has sent no healthy reading for the configured minutes, or reports a state other than RUNNING / a failed health. Its applications are not served. One alert per server per window. |
| `WLS-STUCK-THREADS` | 4 | WebLogic reports stuck threads (a request running longer than Stuck Thread Max Time, 600 s by default) at or above the threshold. Requests queue behind them. Take a thread dump (APM -> WebLogic -> Servers) to see where each one waits. |
| `WLS-HEAP-HIGH` | 3 | The JVM heap stayed above the threshold in every reading of the last minutes: the server spends its time in garbage collection and may fail with OutOfMemoryError. |
| `WLS-DATASOURCE` | 4 | A JDBC data source is not Running, requests are waiting for a connection, or connections leak. The application cannot reach its database or is slowed by the pool. |
| `WLS-DEPLOYMENT-FAILED` | 4 | An application or library of the domain is not in the state Active, or its health is not ok. |
| `WLS-ERROR-BURST` | 3 | The WebLogic server log shows many <Error> / <Critical> lines in the last minutes, or a single line of a critical kind (OutOfMemoryError, deadlock, boot identity not valid, file lock, subsystem failed). The alert names the most frequent code with what usually solves it. |
| `VULN-KEV-PRESENT` | 5 | An endpoint runs software with a vulnerability listed in CISA's Known Exploited Vulnerabilities catalog (attackers use it in the wild). Vulnerabilities → CVEs lists the fixed version / KB and the CISA due date. |
| `VULN-CRITICAL-NEW` | 4 | A critical vulnerability (CVSS 9.0 or more, or rated critical by the vendor) was found on an endpoint for the first time — after a software change, or because the CVE was just published. |
| `BACKUP-FAILED` | 4 | A database, application-server or RADIS backup run failed; the run's step log in Administration -> Backups -> History has the exact error. |
| `BACKUP-MISSED` | 4 | A backup policy's schedule produced no successful backup for more than one interval (agent offline, outside the run window, RADIS down, or every run failing). |
| `BACKUP-RETENTION-ERROR` | 3 | Old backups selected by a policy's retention rule could not be deleted from the bucket (missing delete permission, network). |
| `BACKUP-RANSOMWARE` | 5 | An incremental file backup found ransomware signals on the source (a large share of files changed, ransomware file extensions, ransom notes, text files that look encrypted). The backup was kept as evidence and the policy's retention is frozen so the clean older backups stay; release it in Administration -> Backups after checking the machine. |
| `BACKUP-TAMPERED` | 5 | The daily integrity check found a backup object that RADIS wrote missing from the bucket or with a different size - deleted or overwritten outside RADIS. |
| `BACKUP-LOG-GAP` | 4 | A policy with continuous log backup has no successful log backup for more than three intervals: a restore could not reach the last minutes. |
| `WAF-AUTOSCALE-FAILED` | 4 | An automatic or console scale-out / scale-in of a WAF HA group failed (Oracle Cloud error, node job failed, sites not deployed, drain or removal timeout). The group keeps serving with its other nodes; automatic scaling of the group is paused until an admin resumes it. WAF -> Admin -> group -> Scaling shows the action's step log. |
| `WAF-AUTOSCALE-RECOMMEND` | 2 | A WAF HA group's scaling policy in recommend-only mode (or a group without an OCI load balancer) would add or remove nodes now. Nothing was changed; the alert carries the reasons and, for manual groups, the command for a new node. |
| `WAF-DNS-FAILOVER` | 3 | v9.5: a WAF HA group served through DNS only (front door dns): a node stopped answering (or came back) and RADIS changed the A / AAAA records of the group's hostnames at the DNS provider, or no node was healthy and DNS was left unchanged. Resolvers follow within the record TTL. |
| `PATCH-INSTALL-FAILED` | 3 | A patch install or rollback batch (Compliance -> Patches -> Patch jobs) finished with agents whose job failed: updates not installed, package manager locked, pre-checks failed, verification after the reboot failed or the machine did not come back. One alert per batch. |
| `PATCH-REBOOT-OVERDUE` | 2 | A patch job installed updates that need a reboot (policy 'never', or the reboot could not be scheduled) and the agent still reports a pending reboot `hours` later - the fixes are not active yet. One alert per job. |
| `OS-UPGRADE-FAILED` | 4 | An OS version upgrade (leapp / do-release-upgrade / Windows feature update) failed or the machine did not come back with the new version. Check the console of the machine; restore the snapshot / backup if it does not boot. |
| `K8S-POD-CRASHLOOP` | 3 | A pod's container is in CrashLoopBackOff (it keeps exiting and the kubelet backs off restarting it) with at least the given restarts. |
| `K8S-NODE-NOTREADY` | 4 | A node's Ready condition has been False / Unknown for the given minutes (kubelet down, network partition, resource pressure). |
| `K8S-DEPLOY-UNAVAILABLE` | 3 | A Deployment has fewer available replicas than desired (Available condition not True) for the given minutes. |
| `K8S-OOMKILLED` | 3 | A container was killed for exceeding its memory limit (last termination reason OOMKilled) or the node reported an OOM kill. |
| `K8S-PRIVILEGED-POD` | 4 | A pod runs a container with securityContext.privileged=true — it has full access to the node (container escape). |
| `K8S-HOSTPATH-MOUNT` | 3 | A pod mounts a directory of the node (hostPath) — it can read or change node files. |
| `K8S-CLUSTER-ADMIN-BINDING` | 4 | A ClusterRoleBinding gives cluster-admin to a user, group or service account that is not a Kubernetes system identity. |
| `K8S-API-UNREACHABLE` | 4 | RADIS could not read the cluster's API server for the given minutes (network, certificate, expired or revoked token). |
| `CONTAINER-RESTART-LOOP` | 3 | A container restarted again and again within the window (crash loop): the application fails at start, a dependency is down, or something kills it. Containers -> the container -> Logs shows why. |
| `CONTAINER-PRIVILEGED-NEW` | 4 | A container runs privileged (every Linux capability and the host's devices) - from inside it the host can be taken over (escape to host). Expected only for node agents, CNI / storage drivers and similar. |
| `CONTAINER-OOM` | 3 | The kernel killed a container's process because it reached its memory limit (OOMKilled). Raise the limit or find the leak; repeated OOM kills usually show up as a restart loop too. |
| `EPP-MALWARE-FILE` | 4 | An agent found a file on the hash blocklist or matching a pattern / YARA rule. |
| `EPP-RANSOMWARE` | 5 | An agent saw ransomware behaviour: mass rename / encryption, ransom notes, a guard file touched or shadow copies deleted. |
| `EPP-SUSPICIOUS-FILE` | 3 | Static heuristics scored a file above the policy's threshold. Advisory: nothing was done to the file. |

## Endpoints

### Auth

**`POST /api/v1/2fa/disable`** — Turns off 2FA for the signed-in user and clears the stored secret after verifying both the password and a current TOTP code, then writes an auth.2fa.disable audit entry. Raises 409 if 2FA is not enabled and 401 for a wrong password or code.  
Access: signed-in user.  
Parameters: body: `password`: string; `code`: string  

**`POST /api/v1/2fa/enable`** — Turns on 2FA for the signed-in user after verifying a TOTP code against the stored secret and writes an auth.2fa.enable audit entry. Raises 400 if setup was not run, 409 if already enabled, and 401 for an invalid code.  
Access: signed-in user.  
Parameters: body: `code`: string  

**`POST /api/v1/2fa/setup`** — Generates and stores a new TOTP secret for the signed-in user and returns the secret, otpauth URI and a base64 QR-code PNG. Raises 404 if the user is missing and 409 if 2FA is already enabled.  
Access: signed-in user.  

**`POST /api/v1/create-user`** — Creates a user with the given name, email, role and password (super_admin only) and writes a user.create audit entry. Raises 422 for an unknown role or weak password and 409 if the email already exists.  
Access: admin.  
Parameters: body: `name`: string; `email`: string; `password`: string; `role`: string  

**`DELETE /api/v1/delete-user`** — Deletes the user identified by email (super_admin only), writes a user.delete audit entry and returns 204. Raises 404 if the user is missing and 400 when attempting to delete your own account.  
Access: admin.  
Parameters: body: `email`: string  

**`POST /api/v1/forgot-password`** — Starts a password reset. v9.25.1: first checks that the address has an account, then emails a one-time 6-digit code to it and answers 200 {sent: true, expires_minutes}. 404 when no account uses the address, 403 when the account is switched off, 409 for a trial account that is not verified yet or whose RADIS is being created, 503 when the code could not be sent (no mail account on the server, or the mail server refused) - the code is then withdrawn, so the page never says "sent" for a mail that did not go. Only the code's hash is stored; the code is valid for 15 minutes, single-use and attempt-limited. Rate-limited per IP and per address (429). With RESET_HIDE_UNKNOWN_EMAIL=true an unknown or switched-off address gets the same 200 answer as a known one (nothing is sent).  
Access: signed-in user.  
Parameters: body: `email`: string  

**`GET /api/v1/get-users`** — Returns the users (id, name, email, role, 2FA and active flags) ordered by id. Requires an admin or super_admin token. v9.3: only the users of the caller's organization (super admins working across all organizations: every user); GET /rbac/users adds roles, scopes and organizations.  
Access: admin.  

**`POST /api/v1/login`** — Issues an access/refresh JWT pair after checking the email and password; when 2FA is enabled it returns a challenge_token instead of tokens. Rate-limited per IP and per account (429), writes an audit entry, and raises 401 on bad credentials or 403 for a disabled account. v9.6.3: when the sign-in CAPTCHA is on for this address (GET /login-captcha says so) the request must carry captcha_token + captcha_answer (built-in picture) or captcha_response (provider widget); a missing or wrong one raises 428 with what to do, before the password is checked.  
Access: signed-in user.  
Parameters: body: `email`: string; `password`: string; `captcha_token?`: string; `captcha_answer?`: string; `captcha_response?`: string  

**`GET /api/v1/login-captcha`** — What the login page must show for this client right now (public, rate-limited per IP): `required` false when no CAPTCHA is asked; otherwise the built-in picture (`picture` as a data: URI and its signed `token`, valid 3 minutes, usable once) or the provider's widget (`provider`, `site_key`, `script`, `widget_class`, `field`). Each call makes a new picture.  
Access: signed-in user.  

**`GET /api/v1/login-captcha/settings`** — The sign-in CAPTCHA setting of this installation (admin): mode, the failure threshold, the provider and its site key, and `has_secret` — the provider's secret key itself is never returned. Also lists the modes and providers to choose from.  
Access: admin.  

**`PUT /api/v1/login-captcha/settings`** — Changes the sign-in CAPTCHA (admin): off, always, or after N failed sign-ins from one address; the built-in RADIS picture or Turnstile / hCaptcha / reCAPTCHA v2 with this installation's keys (the secret key is stored encrypted and kept when the field is left empty). Raises 400 for an unknown mode or provider, a threshold outside 1-20, or a provider without its site key or secret key. Audited (never the secret).  
Access: admin.  
Parameters: body: `mode`: string — off | always | after_failures; `after?`: integer — failed sign-ins from one address in 15 minutes before the CAPTCHA is asked; `provider?`: string — builtin | turnstile | hcaptcha | recaptcha; `site_key?`: string; `secret?`: string — the provider's secret key; leave empty to keep the stored one  

**`POST /api/v1/login/2fa`** — Completes a 2FA login by checking the TOTP code against the user named in the challenge_token and returns an access/refresh token pair, writing an audit entry. Rate-limited (429); raises 401 for an invalid challenge or code and 403 for a disabled account.  
Access: signed-in user.  
Parameters: body: `challenge_token`: string; `code`: string  

**`POST /api/v1/refresh-access-token`** — Validates a refresh token, re-reads the user, and returns a fresh access token carrying the current role. Raises 401 when the token is invalid or the account no longer exists or is disabled.  
Access: signed-in user.  
Parameters: body: `refresh_token`: string  

**`POST /api/v1/reset-password`** — Completes a password reset: re-checks the code, enforces the password policy and sets the new password, then burns the code. v9.25.1: for a trial account that has no RADIS yet (SaaS mode) it sets the trial password (12 characters or more) and answers {reset, trial_setup: true}. Raises 400 for a wrong, expired or used code (a wrong code counts against the attempt limit) and 422 for a password that fails the policy. Writes an auth.password.reset audit entry. Rate-limited per IP (429). v9.21.1.  
Access: signed-in user.  
Parameters: body: `email`: string; `code`: string; `newPassword`: string  

**`POST /api/v1/signup`** — Bootstraps the first super_admin. Closed once any user exists.  
Access: admin.  
Parameters: body: `name`: string; `email`: string; `password`: string  

**`PUT /api/v1/update-user`** — Updates the name, password, role and/or is_active flag of the user identified by email (super_admin only) and writes a user.update audit entry. Raises 404 if the user is missing, 422 for a bad role or password, and 400 when demoting or disabling your own account.  
Access: admin.  
Parameters: body: `email`: string; `name?`: string; `password?`: string; `role?`: string; `is_active?`: boolean  

**`POST /api/v1/verify-code`** — Checks a reset code without consuming it, so the UI can move to the new-password step. Raises 400 when the code is wrong, expired, already used or out of tries; a wrong code counts against the attempt limit. Rate-limited per IP (429). v9.21.1.  
Access: signed-in user.  
Parameters: body: `email`: string; `code`: string  

### SaaS accounts

**`GET /api/v1/saas/admin/accounts`** — Operator: every customer account with its state, trial days, RADIS process (running, memory, restarts) and address, newest first; plus {limits {max_accounts, used}, mail_ready, public_base, problems [..]} - problems are settings that stop sign-up from working (PUBLIC_BASE_URL, SAAS_MQTT_SECRET, no mail account), in words. Super admin of this server only. Secrets, passwords and tokens are never part of the answer.  
Access: signed-in user.  

**`GET /api/v1/saas/admin/accounts/{account_id}`** — Operator: one account with its history (every step with time and who) and the last lines of its RADIS's log (passwords in connection strings are replaced by ***). Super admin of this server only.  
Access: signed-in user.  
Parameters: `account_id` (path, integer)  

**`POST /api/v1/saas/admin/accounts/{account_id}/delete`** — Operator: ends an account for good - stops its RADIS and DELETES ITS DATABASE with everything in it. Cannot be undone. Needs the company name typed exactly and a reason. The account row and its history stay (state ended) as the record of the trial and the agreement; its place becomes free. Refused (409) while the RADIS is running: suspend it first, so that a running customer is never deleted by one click. 400 when the typed name differs.  
Access: signed-in user.  
Parameters: `account_id` (path, integer); body: `company`: string; `reason`: string  

**`POST /api/v1/saas/admin/accounts/{account_id}/extend`** — Operator: gives a trial 1 to 90 more days, with the reason. Counted from the trial's end, or from today when it has already ended; a suspended trial runs again. Written to the account's history and the audit log. 409 for an account that is not a trial (never started, already paid, deleted).  
Access: signed-in user.  
Parameters: `account_id` (path, integer); body: `days`: integer; `reason`: string  

**`POST /api/v1/saas/admin/accounts/{account_id}/paid`** — Operator: records that the account is paid until a date (YYYY-MM-DD, in the future; the RADIS runs until the end of that day, UTC). The account becomes active and, if it was suspended, runs again. This is a record the operator makes after receiving money or a purchase order - RADIS collects nothing itself in v9.17.0. 400 for a date in the past or not a date; 409 for an account without a RADIS.  
Access: signed-in user.  
Parameters: `account_id` (path, integer); body: `paid_until`: string; `note?`: string  

**`POST /api/v1/saas/admin/accounts/{account_id}/resume`** — Operator: starts a suspended account's RADIS again. Needs time left: a paid-until date in the future or a trial end in the future (extend the trial or record the payment first) - otherwise 409 with that sentence.  
Access: signed-in user.  
Parameters: `account_id` (path, integer); body: `reason`: string  

**`POST /api/v1/saas/admin/accounts/{account_id}/retry`** — Operator: tries again to create the RADIS of an account whose creation failed (state failed). The customer's acceptance and details are kept. 409 in any other state.  
Access: signed-in user.  
Parameters: `account_id` (path, integer)  

**`POST /api/v1/saas/admin/accounts/{account_id}/suspend`** — Operator: stops the account's RADIS now, with the reason. Sign-in then says the account is not running; its agents cannot deliver; the database is kept untouched. 409 when it is not running.  
Access: signed-in user.  
Parameters: `account_id` (path, integer); body: `reason`: string  

**`POST /api/v1/saas/admin/accounts/{account_id}/verify-link`** — Operator: makes a new verification link for an account that has not verified its email, tries to mail it, and returns {link, sent, mail_error} so the operator can pass it on when this server cannot send mail. The link is shown once and stored only as a hash. 409 when the email is already verified.  
Access: signed-in user.  
Parameters: `account_id` (path, integer)  

**`GET /api/v1/saas/admin/mail`** — v9.25.2 - operator: the mail accounts this server sends verification links and reset codes with, in the order they are tried: {accounts [{key, origin env|console, kind, label, sender, server}], notes [..], ready}. "env" are the settings the RUNNING server sees (a change to .env counts only after docker compose up -d); "console" are the active, verified Gmail and Outlook 365 senders saved under Alerts > Channels. notes are half-filled settings in words. Never a password or secret. Super admin of this server only.  
Access: signed-in user.  

**`POST /api/v1/saas/admin/mail/test`** — v9.25.2 - operator: sends one short test mail to the given address with EVERY mail account of this server and returns each one's result: {accounts [{label, sender, server, ok, error}], notes}. error is the reason in words followed by the mail server's own answer, so a wrong app password, a blocked port and a refused address can be told apart. 400 for an invalid address, 409 when there is no account at all, 429 after 10 tests in 10 minutes. Written to the audit log. Super admin of this server only.  
Access: signed-in user.  
Parameters: body: `to?`: string  

**`GET /api/v1/saas/admin/settings`** — Operator: the agreement text and version, the monthly price before GST (null = not decided, the pages then say so), the GST percent and whether sign-up is open. v9.25.1: agreement_is_standard is true while no text of the operator's own is saved - customers then accept the standard trial terms that are returned here.  
Access: signed-in user.  

**`PUT /api/v1/saas/admin/settings`** — Operator: saves the agreement text, its version, the price, the GST percent and whether sign-up is open (only the fields that are sent). A changed agreement text needs a NEW version name - acceptances already recorded keep the version and hash of the text they saw (400 otherwise). Audited without the text.  
Access: signed-in user.  
Parameters: body: `agreement_version?`: string; `agreement_text?`: string; `price_inr?`: integer; `clear_price?`: boolean; `gst_percent?`: integer; `signup_open?`: boolean  

**`GET /api/v1/saas/info`** — What the sign-in and sign-up pages need to know. Returns {mode: onprem|saas|tenant}; on a SaaS installation also {signup_open, agreement_ready (always true since v9.25.1: the standard trial terms apply until the operator saves a text of their own), agreement_standard, places_left, trial_days, confirm_day, operator, price_inr (per month before GST, null = not decided), gst_percent, agreement_version, payments: "not_connected" (v9.17.0 has no payment gateway: the payment step records the details and debits nothing)}. On a customer's RADIS {mode: "tenant", company_slug}. No token needed; nothing about any account is returned.  
Access: signed-in user.  

**`POST /api/v1/saas/internal/reset-mail`** — v9.25.1 - called by a customer's own RADIS on the same machine, not by people: a customer RADIS holds no mail account, so it asks this server to mail a password-reset code to one of its users. Needs the company's slug and the key derived from that RADIS's own secret (403 otherwise); the mail is always the fixed reset-code text, the code must be 6 digits, at most 40 per company per hour (429). Returns {sent, error} - error says in words why the mail did not go.  
Access: signed-in user.  
Parameters: body: `slug`: string; `key`: string; `to`: string; `code`: string  

**`POST /api/v1/saas/login`** — Sign-in for an account that has no RADIS yet (between "password chosen" and "RADIS created"). Returns {onboarding_token, account} - the token is for the /saas/onboarding endpoints only. An account whose RADIS exists answers 409 {use: "console"}: it signs in on the normal sign-in page. 401 for a wrong email or password (the same answer for an unknown address); rate-limited per address.  
Access: signed-in user.  
Parameters: body: `email`: string; `password`: string  

**`GET /api/v1/saas/onboarding`** — The state of the signed-in account's onboarding: {account {status, company, steps {email_verified, password_set, payment, agreement}, provision_step, provision_error, trial, login_url, database, agent_port}, agreement {version, text, operator}, price {price_inr, gst_percent, gst_inr, total_inr}, payments: "not_connected"}. Poll it while status is "provisioning"; provision_step goes database -> tables -> starting -> ready.  
Access: signed-in user.  
Parameters: `authorization` (header, string)  

**`POST /api/v1/saas/onboarding/agreement`** — Accepts the agreement and starts creating the account's RADIS. Needs accepted = true, the full name typed as signature, and the version of the text that was shown (409 when the operator changed the text meanwhile - show the new one). Recorded: name, designation, email, time, IP address, version and the SHA-256 of the exact text. Then the RADIS is created in the background (own database, the signer as its super admin); poll GET /saas/onboarding. 400 without acceptance, name, verified email, password or payment details; 409 when a RADIS already exists or is being created; 503 when every place is taken (the operator is told).  
Access: signed-in user.  
Parameters: `authorization` (header, string); body: `accepted?`: boolean; `full_name?`: string; `version?`: string  

**`POST /api/v1/saas/onboarding/payment`** — Records the payment details of the account: the UPI ID (name@bank) and, optionally, the GSTIN (15 characters, checked for its form only). v9.17.0 has NO payment gateway: nothing is debited, no autopay mandate is created, and the answer says so (payment_state "recorded"). 400 for a UPI ID or GSTIN of the wrong form; 409 once the RADIS exists.  
Access: signed-in user.  
Parameters: `authorization` (header, string); body: `upi_id?`: string; `gstin?`: string  

**`POST /api/v1/saas/password`** — Sets the account's password with the password_token from /saas/verify (once). The password needs 12 characters or more. It is stored as an Argon2 hash and moves into the customer's own RADIS when that is created. 400 for a weak password or a token that is not valid any more; 409 when the RADIS already exists (the password is then changed inside it).  
Access: signed-in user.  
Parameters: body: `token`: string; `password`: string  

**`POST /api/v1/saas/signup`** — Starts a trial account: first name, last name, contact number, email, designation and company name (all needed). Creates the account in the state pending_verify and sends the verification link (valid 24 hours, once) to the email. Returns {sent: true|false, mail_error} - when this server cannot send mail the account still exists and the operator can pass the link on from the accounts page; the answer says so and never claims a mail was sent. An address that already has an account gets the same answer and a fresh link while it is unverified (nothing reveals whether an address is known). 400 with the list of problems for missing or invalid fields, 403 when sign-up is closed, 429 after 6 sign-ups per hour from one address.  
Access: signed-in user.  
Parameters: body: `first_name?`: string; `last_name?`: string; `phone?`: string; `email?`: string; `designation?`: string; `company?`: string  

**`GET /api/v1/saas/trial`** — The trial of the company whose console is signed in: {status, company, day, days_total, days_left, trial_end, confirm_due (true from day 21 until a choice is made), confirm_choice, can_confirm (the signed-in user is a super admin of that RADIS), price {price_inr, gst_percent, total_inr}, operator}. The token is checked by the customer's own RADIS. 404 for the operator's own staff and on an on-premises RADIS (the console then shows no banner).  
Access: admin.  

**`POST /api/v1/saas/trial/confirm`** — The customer's answer to "how do you want to continue": choice upi (monthly billing), po (a purchase order - po_number and po_email of the accounts department are needed) or end (the trial ends on its last day). Only a super admin of that company's RADIS may answer; the answer can be changed until the trial's last day. upi and po keep the RADIS running after the last day (status confirmed) until the operator records the payment; end lets it stop. The operator is told by mail. v9.17.0 debits nothing: with upi the operator contacts the customer. 400 for an unknown choice or missing PO details, 403 for a user who is not a super admin, 409 when there is no running trial.  
Access: admin.  
Parameters: body: `choice`: string; `po_number?`: string; `po_email?`: string  

**`POST /api/v1/saas/verify`** — Confirms the email address with the token of the verification link. The link works once and for 24 hours. Returns {company, email, password_token} - the password_token (30 minutes, once) lets the same browser choose the password with POST /saas/password. 400 when the link is unknown, used or too old.  
Access: signed-in user.  
Parameters: body: `token`: string  

### Agent enrollment

**`POST /api/v1/agent-enroll`** — Called by the agent installer (no login; rate-limited per IP) with a one-time enrollment token: creates or updates the agent row and its group, applies any host facts, provisions a per-agent broker account, marks the token used, audits it and returns the MQTT host/port/TLS/credentials and topics. 401 for a bad token, 503 if the broker fails. v9.3: mqtt_host is the server address chosen on the Installation page when the command was generated (stored with the token), else MQTT_PUBLIC_HOST / MQTT_HOST. v9.26.0: when encrypted agent connections are on (AGENT_MQTT_TLS), mqtt_tls is true, mqtt_port is the TLS port and mqtt_ca is the CA certificate (PEM) the agent must verify the broker with; mqtt_plain_port is the port without encryption (used only by agents that connect through the VPN tunnel).  
Access: signed-in user.  
Parameters: body: `token`: string; `agent_name`: string; `host_facts?`: object  

**`GET /api/v1/agent-enroll/pending`** — Lists outstanding enrollment tokens (admin only) — unused, not revoked and not yet expired — newest first, showing the agent name, group, who created it and when it expires; the token itself is never returned. v9.3: only tokens created in the caller's organization.  
Access: admin.  

**`POST /api/v1/agent-enroll/revoke`** — Revokes every unused, not-yet-revoked enrollment token issued for the given agent name (admin only), writes an audit entry and returns how many were revoked.  
Access: admin.  
Parameters: body: `agent_name`: string  

### db-data

**`GET /api/v1/api/db/data`** — Returns the most recent stored rows for one engine and service_name, newest first, with every column of that engine's event table. Query parameters agent_name narrows to one agent, limit (default 1, up to 500) returns a time series, and compact drops null columns. Without service_name, agent_name is required and the agent's most recently inspected service of that engine is used (links from APM name only the agent and the web server). Raises 400 for an unknown engine or when neither service_name nor agent_name is given, and 404 when no rows match.  
Access: signed-in user.  
Parameters: `engine` (query, string, required) — postgresql|mysql|mariadb|oracle|redis|mongodb; `service_name` (query, string) — the service / target name you started; optional when agent_name is given (then that agent's newest service); `agent_name` (query, string) — optional: narrow to one agent; `limit` (query, integer, default 1) — >1 returns a time series; `compact` (query, boolean, default False) — drop null columns  

**`GET /api/v1/api/db/live`** — Returns the latest sample's vitals for one component identified by agent_name, engine and service_name, with each value's delta against the previous sample and the current health_status. Raises 400 for an unknown engine and 404 when no samples are stored yet.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `engine` (query, string, required); `service_name` (query, string)  

**`GET /api/v1/api/db/series`** — Returns bucketed time-series metrics for one component identified by agent_name, engine and service_name: storage, sessions, cache hit, availability and engine-specific extras aggregated in the database, plus a linear growth forecast on the primary series. Query parameters days (default 365) and step (5m, 15m, 1h, 6h, 1d, 1w) set the window and bucket size; raises 400 for an unknown engine or step.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `engine` (query, string, required); `service_name` (query, string); `days` (query, number, default 365); `step` (query, string, default 1d)  

**`GET /api/v1/api/db/started`** — Returns the databases and servers started on the given agent_name, taken from the active credential rows, each joined with its latest stored health event (inspected, health_status, db_version, last_seen). Falls back to distinct hosts seen in the event tables when the credential model is unavailable; raises 500 if credentials cannot be read.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required)  

### SOC2 Reports

**`GET /api/v1/soc2-report/{category}/events`** — Returns a page of raw events for one category (auth, file, network, process, usb) between from_dt and to_dt, with the total count, paging info, column headers and the metrics the category supports. Query parameters metric selects which figure to explain (e.g. failed, high_severity, anomalies), agent_name and q filter, and order, limit and offset control paging. Raises 404 for an unknown category and 400 for an invalid metric or window. v9.3: only events of the caller's organization and agent scope.  
Access: signed-in user.  
Parameters: `category` (path, string); `from_dt` (query, string, required) — Window start (ISO-8601); `to_dt` (query, string, required) — Window end (ISO-8601); `metric` (query, string, default all) — Which bar to explain; see module docstring; `agent_name` (query, string) — Filter to one agent; omit for all; `q` (query, string) — Free-text search within the category; `order` (query, string, default desc) — Sort by time; `limit` (query, integer, default 50); `offset` (query, integer, default 0)  

### Channel accounts

**`GET /api/v1/channel-accounts`** — Returns every stored channel account with its id, label, channel_type, identifier and verified/active flags; credentials are never returned.  
Access: signed-in user.  

**`POST /api/v1/channel-accounts`** — Registers a sender account for an account-based channel (gmail, outlook365, teams, telegram, whatsapp, sms, jira) after verifying the supplied credentials live with the provider, storing them encrypted. Raises 400 for an unknown channel_type or missing credential fields and 401 if verification fails.  
Access: signed-in user.  
Parameters: body: `label`: string; `channel_type`: string; `credentials`: object  

**`DELETE /api/v1/channel-accounts/{account_id}`** — Deletes the channel account identified by account_id. Raises 404 if it does not exist.  
Access: signed-in user.  
Parameters: `account_id` (path, integer)  

**`POST /api/v1/channel-accounts/{account_id}/send`** — Sends a message with the given subject and body from the stored channel account to a recipient given directly or chosen by communication_channel_id. Raises 404 if the account is missing or inactive or the saved recipient is not found, 400 when no recipient is given or it is invalid for the channel, and 502 if the provider send fails.  
Access: signed-in user.  
Parameters: `account_id` (path, integer); body: `recipient?`: string; `communication_channel_id?`: integer; `subject?`: string; `body?`: string  

**`POST /api/v1/channel-accounts/{account_id}/send-file`** — Sends a multipart message with an uploaded file attachment from the stored channel account to a recipient given directly or by communication_channel_id. Raises 404 if the account is missing or inactive, 400 if the channel type cannot carry attachments or no recipient is given, and 502 if the provider send fails.  
Access: signed-in user.  
Parameters: `account_id` (path, integer)  

**`POST /api/v1/channel-accounts/{account_id}/verify`** — v9.6.7: checks a stored sender account again with its provider, using the stored (encrypted) credentials, and returns {id, ok, identifier, detail}. `ok` false carries the provider's reason in `detail` (for Outlook 365: the Mail.Send application permission is missing, with the permissions the app has). The account's verified flag is updated to the result; credentials are never returned. Raises 404 if the account does not exist.  
Access: signed-in user.  
Parameters: `account_id` (path, integer)  

**`POST /api/v1/communication-channels/{channel_id}/send-webhook`** — Posts the subject and body as text to the Slack or Discord webhook URL stored in the communication channel identified by channel_id. Raises 404 if the channel is missing, 400 if it is not a slack or discord channel, and 502 if the webhook call fails.  
Access: signed-in user.  
Parameters: `channel_id` (path, integer); body: `subject?`: string; `body?`: string  

**`POST /api/v1/teams-login/complete`** — Polls Microsoft for the device-code sign-in identified by login_id; while the admin has not finished it returns status pending. On success it verifies the refresh token, stores an encrypted teams channel account and returns its id. Raises 404 for an unknown login_id, 408 when expired, 400 when declined, and 401 if verification fails.  
Access: signed-in user.  
Parameters: body: `login_id`: string  

**`POST /api/v1/teams-login/start`** — Starts a Microsoft Teams device-code sign-in for the given tenant_id and client_id and returns a login_id, the verification URL and the user code the admin must enter. The pending login is kept in memory until completed or expired; raises 400 if Microsoft rejects the request.  
Access: signed-in user.  
Parameters: body: `label`: string; `tenant_id`: string; `client_id`: string  

### Communication

**`POST /api/v1/communication/send`** — Sends a severity-tagged title and message to saved communication channels via email, Outlook, WhatsApp, SMS, Slack, Discord, Teams or Telegram, attaching an optional base64 PDF where the channel supports files, and returns per-channel results. Targets only channel_ids when given, otherwise rows of the given types, otherwise every channel; raises 404 for unknown channel_ids and 400 for invalid base64.  
Access: signed-in user.  
Parameters: body: `title`: string; `message`: string; `severity?`: string; `types?`: string[]; `channel_ids?`: integer[]; `pdf_base64?`: string; `pdf_filename?`: string  

**`GET /api/v1/communication/test-config`** — Returns every saved communication channel with its mapped kind, whether the matching sender is configured and ready, whether it can carry a PDF attachment, and a note explaining any readiness problem. Nothing is sent.  
Access: signed-in user.  

### SOC2 PDF

**`POST /api/v1/soc2-report/fleet-pdf`** — Builds and streams a SOC2 fleet PDF covering the auth, file, network, process and USB reports for each selected agent over the from_dt to to_dt window, with the given bucket. Agents are chosen by agent_ids and/or agent_names, or all agents when neither is given; raises 404 if none match.  
Access: signed-in user.  
Parameters: body: `agent_ids?`: integer[]; `agent_names?`: string[]; `from_dt`: string; `to_dt`: string; `bucket?`: string  

### Agent management

**`POST /api/v1/add-credential`** — Store user_name / password / service_name / dbname for an engine (pre-9.3 generic form; the console now uses POST /monitor-credentials). The password is Fernet-encrypted (v9.3; earlier versions stored an argon2 hash), never returned. Sends stop + start for the engine's inspector to the agent.  
Access: signed-in user.  
Parameters: body: `engine`: string — mysql | mariadb | postgresql | oracle | redis | mongodb; `user_name?`: string; `password?`: string — stored encrypted, never returned; `service_name?`: string — Oracle service name / SID; `dbname?`: string — mysql / postgres / mongo database; `host?`: string; `port?`: integer; `agent_name?`: string  

**`GET /api/v1/agent-installation-command`** — Builds the copy-paste install commands carrying ONE one-time enrollment token (admin only, audited).  
Access: admin.  
Parameters: `os` (query, string, required); `agent_name` (query, string, required); `server_ip` (query, string); `group_name` (query, string, default None); `server` (query, string)  

**`DELETE /api/v1/agents/{agent_name}`** — Remove an agent (v9.2.1, admin): optionally uninstall it on the machine, revoke its broker account and enrollment tokens, delete its state rows (history is kept unless `purge_history`), delete the agents row, audit. Returns the per-table report. 404 when the agent does not exist.  
Access: admin.  
Parameters: `agent_name` (path, string); `uninstall` (query, boolean, default True) — tell the agent to uninstall itself when it is online (agent 9.2.1+); `purge_history` (query, boolean, default False) — also delete its event and metric history (kept by default); `keep_config` (query, boolean, default False) — uninstaller keeps the agent's .env on the machine; `force` (query, boolean, default False) — remove from the server now even when the machine cannot be reached  

**`DELETE /api/v1/agents/{agent_name}/removal`** — Cancel a pending removal (v9.3, admin): the agent stays. 404 when nothing is pending.  
Access: admin.  
Parameters: `agent_name` (path, string)  

**`GET /api/v1/alerts-summary`** — Counts security alerts grouped by severity and by rule id (most frequent first), plus the overall total, from the security_alerts table — the numbers behind the alert widgets on the dashboard. v9.3: only alerts of the caller's organization and agent scope; detections muted by an Events allowlist entry are not counted (`muted` gives their number).  
Access: signed-in user.  

**`GET /api/v1/available-services`** — Asks the agent over MQTT (`list_services`, default 30 s timeout) which service engines it can monitor, and returns them keyed by engine with the credentials already stored for that agent (service name and active flag) under each; 504 if the agent does not respond.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required)  

**`DELETE /api/v1/delete-credential`** — Remove a stored credential.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `service_name` (query, string, required)  

**`GET /api/v1/existing-groups`** — Lists the agent groups of the caller's organization as id and name, for assigning agents to a group at install time (v9.3: users limited to some sites / groups / agents get only the groups they can see).  
Access: signed-in user.  

**`GET /api/v1/get-agents`** — Lists every enrolled agent (name, MAC, hostname, IPs, OS, release, version, architecture, active flag, status, group name and id (both null when the agent is in no group or its group was deleted), last_seen — when it last answered a status ping or sent events, UTC, null if never; v9.1: agent_version (the RADIS-Agent's own version, null for agents older than 9.1), update_available (the current release for its OS is newer), update_state / update_job_id (its latest upgrade job: queued, sent, downloading, installing, restarting, verifying, done, failed, rolled_back, offline, skipped, cancelled; null if never upgraded from the console)) together with counts of agents by status (active, disconnected, pending, never_connected), by operating system and by group. v9.3: only the agents of the caller's organization and scope (sites / groups / agents) are listed and counted.  
Access: signed-in user.  

**`GET /api/v1/get-alerts`** — Sigma security alerts (and the detection engine's), newest last_seen first, paged (page, page_size): optional category, severity (exact), severity_min, agent_name and from_dt / to_dt (last_seen) filters, with the total for paging. v9.3: limited to the agents of the caller's organization and scope (alerts without an agent only for users who see the whole Default organization); detections muted by an Events allowlist entry are left out unless `show_muted` (both) or `muted_only`; each row carries `muted`, `allowlist_id`, `status`.  
Access: signed-in user.  
Parameters: `category` (query, string) — file | process | network | authentication | usb | database; `severity` (query, integer) — 1=info 2=low 3=medium 4=high 5=critical; `severity_min` (query, integer) — is level se upar ke alerts; `agent_name` (query, string); `from_dt` (query, string) — is date/time ke baad (last_seen); `to_dt` (query, string) — is date/time se pehle (last_seen); `page` (query, integer, default 1); `page_size` (query, integer, default 50) — ek page me kitne alerts; `show_muted` (query, boolean, default False) — v9.3: include detections an Events allowlist entry muted; `muted_only` (query, boolean, default False) — v9.3: only the muted detections  

**`GET /api/v1/is-valid-agent-name`** — Checks whether an agent name is still free before installation: returns valid=true when no agent row has that name, and 401 when one already exists.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required)  

**`GET /api/v1/pause-service`** — Pauses one monitored service/inspector on an agent: looks up the credential (404 if missing), sends the `pause` command over MQTT and waits up to AGENT_COMMAND_TIMEOUT (504 when the agent is offline, 409 when it refuses), then marks the credential inactive.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `service_name` (query, string, required)  

**`GET /api/v1/restart-service`** — Restarts one monitored service/inspector on an agent: looks up the credential (404 if missing), sends the `restart` command over MQTT and waits up to AGENT_COMMAND_TIMEOUT (504 when the agent is offline, 409 when it refuses), then marks the credential active again.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `service_name` (query, string, required)  

**`GET /api/v1/running_threads`** — Asks the agent over MQTT (`list_threads`, default 30 s timeout) for its currently running monitor threads and returns the agent's reply unchanged; 504 if the agent does not respond.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required)  

**`GET /api/v1/toggle_status`** — Pauses or resumes an agent: sends `update_status` with the requested `action` (pause or active) to the agent over MQTT (default 30 s timeout) and, on a reply, stores that status on the agent row. 400 for any other action; 504 if a known agent does not respond; an unknown agent returns no data.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `action` (query, string, required)  

### Agent visualisation

**`GET /api/v1/capacity-monitoring/overview`** — Returns one agent's capacity data between `from_dt` and `to_dt`: average CPU, memory, agent CPU, agent memory and bandwidth over the window, the sample count, time series for host CPU/memory/disk and agent CPU/memory/bandwidth, and the disk partitions from the latest sample. 400 if from_dt is not before to_dt.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required) — Agent to report on; `from_dt` (query, string, required) — Window start (ISO-8601); `to_dt` (query, string, required) — Window end (ISO-8601)  

### Agent reports

**`GET /api/v1/soc2-report/auth`** — Authentication / access-control report (logins, failures, privilege use). v9.3: only events of the caller's organization and agent scope (agent_name filters within it).  
Access: signed-in user.  
Parameters: `from_dt` (query, string, required) — Window start (ISO-8601); `to_dt` (query, string, required) — Window end (ISO-8601); `agent_name` (query, string[]) — Filter to one agent; omit for all; `bucket` (query, string, default hour) — Timeseries resolution  

**`GET /api/v1/soc2-report/file`** — File integrity / change-management report (SOC2 CC7-style monitoring). v9.3: only events of the caller's organization and agent scope (agent_name filters within it).  
Access: signed-in user.  
Parameters: `from_dt` (query, string, required) — Window start (ISO-8601); `to_dt` (query, string, required) — Window end (ISO-8601); `agent_name` (query, string[]) — Filter to one agent; omit for all; `bucket` (query, string, default hour) — Timeseries resolution  

**`GET /api/v1/soc2-report/network`** — Network boundary / data-transfer report (egress + top talkers). v9.3: only events of the caller's organization and agent scope (agent_name filters within it).  
Access: signed-in user.  
Parameters: `from_dt` (query, string, required) — Window start (ISO-8601); `to_dt` (query, string, required) — Window end (ISO-8601); `agent_name` (query, string[]) — Filter to one agent; omit for all; `bucket` (query, string, default hour) — Timeseries resolution  

**`GET /api/v1/soc2-report/process`** — Process execution / workload report (malware & resource anomalies). v9.3: only events of the caller's organization and agent scope (agent_name filters within it).  
Access: signed-in user.  
Parameters: `from_dt` (query, string, required) — Window start (ISO-8601); `to_dt` (query, string, required) — Window end (ISO-8601); `agent_name` (query, string[]) — Filter to one agent; omit for all; `bucket` (query, string, default hour) — Timeseries resolution  

**`GET /api/v1/soc2-report/usb`** — Removable-media report (device usage + data-transfer / exfil watch). v9.3: only events of the caller's organization and agent scope (agent_name filters within it).  
Access: signed-in user.  
Parameters: `from_dt` (query, string, required) — Window start (ISO-8601); `to_dt` (query, string, required) — Window end (ISO-8601); `agent_name` (query, string[]) — Filter to one agent; omit for all; `bucket` (query, string, default hour) — Timeseries resolution  

### Communication channels

**`POST /api/v1/add-communication-channels`** — Creates a communication channel with the given name, type and value and returns the stored row. Requires an admin or super_admin token; raises 401 if a channel with the same name already exists.  
Access: admin.  
Parameters: body: `type`: string; `name`: string; `value`: string  

**`GET /api/v1/communication-channels`** — Returns all saved communication channels (recipients and webhooks) grouped by channel type, each with its id, name and value.  
Access: signed-in user.  

**`DELETE /api/v1/delete-communicaiton-channel`** — Remove a stored credential.  
Access: admin.  
Parameters: `communication_channel_id` (query, integer, required)  

### Compliance

**`DELETE /api/v1/compliance/attestations/{attestation_id}`** — Revokes an attestation (kept for the audit trail, no longer counted) and re-evaluates the controls. Admin or super_admin; 404 if unknown.  
Access: admin.  
Parameters: `attestation_id` (path, integer)  

**`GET /api/v1/compliance/attestations/{attestation_id}/file`** — Downloads the evidence file of an attestation. 404 if there is none.  
Access: signed-in user.  
Parameters: `attestation_id` (path, integer)  

**`GET /api/v1/compliance/controls`** — Returns compliance controls ordered by verdict (fail, partial, not_assessed, manual, pass) then severity, each with its evidence items, per-agent results, coverage gaps, evidence sources and automation (automated/manual). Optional query parameters source, verdict and category narrow the list.  
Access: signed-in user.  
Parameters: `source` (query, string); `verdict` (query, string); `category` (query, string)  

**`GET /api/v1/compliance/controls/{control_id}`** — Returns one control by its control_id together with its regulatory source, its attestations (manual evidence, newest first, without file contents) and every deviation recorded against it, each with the affected asset. Raises 404 if the control does not exist.  
Access: signed-in user.  
Parameters: `control_id` (path, string)  

**`GET /api/v1/compliance/controls/{control_id}/attestations`** — Returns the current (not revoked) attestations of a control, newest first: statement, evidence date, valid until (and whether it has expired), attached file name/type/size/SHA-256, who attested and when.  
Access: signed-in user.  
Parameters: `control_id` (path, string)  

**`POST /api/v1/compliance/controls/{control_id}/attestations`** — Attaches evidence to a MANUAL control: a statement (10–4000 chars), the evidence date, an optional valid-until date and an optional file (≤ 15 MB, stored with its SHA-256), attested by the signed-in user now. The control is re-evaluated and shows as attested — never as passed. Analyst, admin or super_admin; 404 unknown control, 409 for an automated control, 413 file too large, 422 bad dates.  
Access: admin.  
Parameters: `control_id` (path, string)  

**`GET /api/v1/compliance/dashboard`** — Returns everything the compliance page needs in one call: overview, inventory, OS and DB patching, sources, all controls (with evidence, per-agent results and coverage gaps), latest-run deviations, the static dataflow description, the scheduled reports, `sample_mode` (dev sample flag) and the last evaluation status.  
Access: signed-in user.  

**`GET /api/v1/compliance/dataflow`** — Returns the static description of the compliance data pipeline (sources, collection, normalisation, engine and outputs stages plus rule sources).  
Access: signed-in user.  

**`GET /api/v1/compliance/deviations`** — Returns the deviations of the latest report run, each with its control title, source, category and asset, plus a NEW/CLOSED/REOPENED/UNCHANGED summary, the latest and previous runs and the alert routing rules. Optional query parameters change and state filter the items.  
Access: signed-in user.  
Parameters: `change` (query, string); `state` (query, string)  

**`POST /api/v1/compliance/deviations/{deviation_id}/acknowledge`** — Marks a deviation as acknowledged by the signed-in user's email with the current timestamp, writes a compliance.deviation.ack audit entry with the optional note, and returns the updated row. Raises 404 if the deviation does not exist.  
Access: signed-in user.  
Parameters: `deviation_id` (path, integer); body: `note?`: string  

**`POST /api/v1/compliance/evaluate`** — Runs the evidence engine now: evaluates every control of the built-in RBI CSF 2016, RBI IT Governance 2023 and DPDP library from live data, stores verdicts, a report run and the deviation diff, and returns the run summary (verdict counts, open/new/closed deviations, duration). Analyst, admin or super_admin; 409 while the dev-only sample data flag is on.  
Access: admin.  

**`GET /api/v1/compliance/inventory`** — Returns the asset inventory grouped by asset class, owner and discovery method, the list of unmanaged assets, and total/active agent counts. v9.3: assets of the caller's agents only (assets without an agent only for users who see the whole Default organization).  
Access: signed-in user.  

**`GET /api/v1/compliance/os`** — Returns the OS-level compliance report as JSON: summary (agents, judged, fleet score, lowest agent, failed and unknown checks), score per OS family, one row per agent (score, pass / fail / unknown / N/A counts, when judged, the full check list with result, evidence and remediation), the failed controls across the fleet with the agents that fail each, and the daily score trend over `days`. Agents without a benchmark judgement say why.  
Access: signed-in user.  
Parameters: `days` (query, integer, default 30)  

**`GET /api/v1/compliance/os/report`** — Same as GET /compliance/os, optionally narrowed to one agent (404 if that agent is not enrolled).  
Access: signed-in user.  
Parameters: `agent` (query, string); `days` (query, integer, default 30)  

**`GET /api/v1/compliance/os/report.pdf`** — Downloads the OS-level compliance report as a branded PDF: cover, summary (fleet score, per-OS table, agent table), failed controls with remediation and the agents failing each, then one page per judged agent with its full check table and evidence. `agent` narrows it to one agent.  
Access: signed-in user.  
Parameters: `agent` (query, string); `days` (query, integer, default 30)  

**`GET /api/v1/compliance/os/trend`** — Returns the daily OS benchmark score per agent (last judgement of each day) for the last `days` days, for one agent or all, from the os_compliance_results history.  
Access: signed-in user.  
Parameters: `agent` (query, string); `days` (query, integer, default 30)  

**`GET /api/v1/compliance/os/{agent_name}`** — Returns one agent's latest OS benchmark judgement: score, counts, benchmark name, when it was judged and from which posture, and every check (id, title, CIS reference, category, result pass | fail | unknown | not_applicable, the evidence string, remediation for anything not passing). 404 if the agent has no judgement.  
Access: signed-in user.  
Parameters: `agent_name` (path, string)  

**`GET /api/v1/compliance/overview`** — Returns the compliance KPI tiles: asset totals and coverage, OS and DB patch compliance, control verdict counts (pass/partial/fail/not_assessed/manual; `percent` = passing share of the automated controls), deviation change counts from the latest evidence-engine run, critical security alerts in the last 24 hours, open critical deviations and the last run. Seeded sample rows are excluded unless the dev sample flag is on.  
Access: signed-in user.  

**`GET /api/v1/compliance/patches`** — Returns the fleet patch picture: tiles (agents with pending security updates, agents with overdue security updates — pending longer than the PATCH-OVERDUE days —, reboot pending / overdue, agents whose Windows build is behind the admin-entered latest build, last and oldest scan, per-OS totals) and one row per enrolled agent with its latest inventory (OS, build and build comparison, installed / pending security / critical / total, last install, reboot pending since, kernel running vs installed, scan age, collector errors). Agents that have not sent an inventory have `inventory: null`.  
Access: signed-in user.  

**`GET /api/v1/compliance/patches/builds`** — Returns the admin-maintained table of latest known Windows builds: per major build (e.g. 26100 = Windows 11 24H2) the latest UBR, the KB that ships it, its release date and a note. The Patches tab compares each Windows agent's build.UBR against it; a version with no row is shown as unknown, never guessed.  
Access: signed-in user.  

**`PUT /api/v1/compliance/patches/builds`** — Replaces the latest-builds table with the given rows (admin / super_admin; audited). Each row: build (4–6 digits), label, latest_ubr, latest_kb, released_at (ISO date), note. Duplicate builds are rejected (422).  
Access: admin.  
Parameters: body: `builds`: api__v1__compliance_patch_api__BuildIn[]  

**`GET /api/v1/compliance/patches/{agent_name}`** — Returns one agent's latest patch inventory (same fields as the fleet row, plus Defender signature details, sources and errors) with its items: kind installed | pending, id (KB / package), title, severity (critical, security, definition, driver, other), date (installed on / released), first_seen (when RADIS first saw a pending item), age in days, source, and version / advisory / MSRC severity where known. Filters: kind, severity, q (id or title contains). 404 when the agent has not sent an inventory.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `kind` (query, string); `severity` (query, string); `q` (query, string); `limit` (query, integer, default 2000)  

**`GET /api/v1/compliance/patches/{agent_name}/export.csv`** — Downloads the agent's patch items (same filters as GET /compliance/patches/{agent}) as CSV: agent, kind, id, title, severity, date, first_seen, age_days, source, version, advisory, msrc_severity.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `kind` (query, string); `severity` (query, string); `q` (query, string)  

**`POST /api/v1/compliance/patches/{agent_name}/scan`** — Asks the agent to collect and send its patch inventory now (MQTT command `patch_scan`; up to 15 min on Windows because the Windows Update search contacts WU/WSUS) and returns the agent's answer (counts, reboot pending, collector errors). Analyst, admin or super_admin; audited. 504 if the agent does not answer, 409 if its version has no patch collector.  
Access: admin.  
Parameters: `agent_name` (path, string)  

**`GET /api/v1/compliance/patching`** — Returns the patch posture for one component type selected by the query parameter type (os or db): per-family N/N-1/older/EoS counts with a compliance percentage, every asset's patch row, and the exception, SLA-breach and end-of-support subsets.  
Access: signed-in user.  
Parameters: `type` (query, string, default os)  

**`GET /api/v1/compliance/posture`** — Returns every enrolled agent with its latest endpoint posture report (agent v8.8 posture collector): OS, when it was collected and received, agent version, the normalised posture (anti-malware, firewall, disk encryption, patching, administrators, password policy, screen lock, remote access, USB, time sync, hardening) and the checks that failed on the machine. Agents without a report have `posture: null`. v9.3: the caller's organization / scope only.  
Access: signed-in user.  

**`POST /api/v1/compliance/posture/{agent_name}/scan`** — Asks the agent to collect and send a posture report now (MQTT command `posture_scan`, 240 s timeout) and returns its answer; the controls are re-evaluated shortly after the report arrives. 504 if the agent does not answer, 409 if its version has no posture collector.  
Access: admin or analyst.  
Parameters: `agent_name` (path, string)  

**`GET /api/v1/compliance/report`** — Returns the evidence report for a framework (rbi = RBI CSF 2016 + IT Governance 2023, dpdp, all): sources, when controls were last evaluated, summary (automated pass/partial/fail/no-data, manual attested/missing, automated pass %), scope (agents, which sent posture and when), every coverage gap, and per control its status, reason, evidence items, per-agent results, evidence sources and attestations.  
Access: signed-in user.  
Parameters: `framework` (query, string, default rbi)  

**`GET /api/v1/compliance/report-types`** — Returns what the scheduled-report editor offers: the report generators (rbi, compliance, dpdp, soc2), cadences, the saved communication channels (id, name, type and whether that type gets the PDF attached), the sender accounts (Gmail / Outlook 365 / Teams Graph) and whether the server .env email sender is configured.  
Access: signed-in user.  

**`GET /api/v1/compliance/report.pdf`** — Downloads the same evidence report as GET /compliance/report as a PDF: summary, scope and coverage gaps, control status table, then per control the clause, finding, evidence, per-agent results and attestations.  
Access: signed-in user.  
Parameters: `framework` (query, string, default rbi)  

**`GET /api/v1/compliance/routing-rules`** — Returns all alert routing rules ordered by id (seeded sample rules are hidden outside dev sample mode).  
Access: signed-in user.  

**`GET /api/v1/compliance/scheduled-report-runs/{run_id}/file`** — Downloads the PDF a scheduled-report run generated. 404 if the run is unknown or produced no file.  
Access: signed-in user.  
Parameters: `run_id` (path, integer)  

**`GET /api/v1/compliance/scheduled-reports`** — Returns every scheduled report ordered by id with its report label, equivalent cron, next/last run and last status (seeded sample schedules are hidden outside dev sample mode).  
Access: signed-in user.  

**`POST /api/v1/compliance/scheduled-reports`** — Creates a scheduled report: report_type (rbi | compliance | dpdp | soc2), cadence daily/weekly/monthly at run_time (HH:MM) in an IANA timezone (weekly: day_of_week 0=Mon; monthly: day_of_month 1–28), email recipients, saved channel_ids, optional sender_account_id, enabled. Computes next_run_at, records the caller as created_by, writes a compliance.schedule.create audit entry and returns the row. Admin or super_admin only; 422 on invalid input.  
Access: admin.  
Parameters: body: `name`: string; `report_type?`: string; `cadence?`: string; `run_time?`: string; `timezone?`: string; `day_of_week?`: integer; `day_of_month?`: integer; `format?`: string; `recipients?`: string[]; `channel_ids?`: integer[]; `channels?`: string[]; `sender_account_id?`: integer; `filters?`: object; `enabled?`: boolean; `cron?`: string  

**`DELETE /api/v1/compliance/scheduled-reports/{report_id}`** — Deletes the scheduled report identified by report_id together with its run history and writes a compliance.schedule.delete audit entry. Requires an admin or super_admin token; raises 404 if the report does not exist.  
Access: admin.  
Parameters: `report_id` (path, integer)  

**`PUT /api/v1/compliance/scheduled-reports/{report_id}`** — Replaces every field of the scheduled report identified by report_id with the request body (same fields and validation as create), recomputes next_run_at, writes a compliance.schedule.update audit entry and returns the updated row. Admin or super_admin only; 404 if the report does not exist, 422 on invalid input.  
Access: admin.  
Parameters: `report_id` (path, integer); body: `name`: string; `report_type?`: string; `cadence?`: string; `run_time?`: string; `timezone?`: string; `day_of_week?`: integer; `day_of_month?`: integer; `format?`: string; `recipients?`: string[]; `channel_ids?`: integer[]; `channels?`: string[]; `sender_account_id?`: integer; `filters?`: object; `enabled?`: boolean; `cron?`: string  

**`POST /api/v1/compliance/scheduled-reports/{report_id}/run`** — Runs the scheduled report now (Run now): generates the PDF, delivers it to every recipient and channel, records a run (status ok | partial | failed with per-target results) and returns it. The regular schedule is unchanged. Admin or super_admin only; 404 if the report does not exist.  
Access: admin.  
Parameters: `report_id` (path, integer)  

**`GET /api/v1/compliance/scheduled-reports/{report_id}/runs`** — Returns the run history of one scheduled report, newest first (up to `limit`, the last 30 are kept): trigger, status, start/finish, error, per-target deliveries and the generated file name/size.  
Access: signed-in user.  
Parameters: `report_id` (path, integer); `limit` (query, integer, default 30)  

**`POST /api/v1/compliance/seed-demo`** — DEV ONLY. Loads the labelled SAMPLE compliance data set (super_admin) and writes a compliance.seed audit entry — only when COMPLIANCE_DEMO_SEED=true and APP_ENV is not production, otherwise 403. Seeding is skipped when the compliance tables already contain data unless the query parameter force=true, which first deletes the existing compliance rows.  
Access: admin.  
Parameters: `force` (query, boolean, default False)  

**`GET /api/v1/compliance/sources`** — Returns every regulatory source with its sync state and, per source, the pass/partial/fail/not_assessed/manual control counts and the passing percentage of its automated controls.  
Access: signed-in user.  

**`POST /api/v1/compliance/sources/upload-pdf`** — Registers a customer policy document as its own rule source. Requirement extraction from the PDF is the compliance engine's job (next slice); here we store the document identity so controls can be traced back to it.  
Access: admin.  

### Me / overview

**`GET /api/v1/audit-logs`** — Returns a page of audit-log entries, newest first, with the total count and the list of distinct actions. Needs read on Activity Logs (v9.3: Org admin, Auditor and Super admin by default); entries are those of the caller's organization (entries without one count as Default; super admins working across all organizations see every entry). Query parameters action (prefix), actor (email substring), outcome and q (free text over target, actor and action) filter the results; page and page_size control paging.  
Access: signed-in user.  
Parameters: `action` (query, string); `actor` (query, string); `outcome` (query, string); `q` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`GET /api/v1/me`** — Returns the signed-in user's own profile: id, name, email, role (the pre-9.3 role name: super_admin, admin, analyst or view_only), two_fa_enabled and timezone (the IANA zone the console displays times in, or null when the user follows the browser's zone). v9.3 adds the user's access: role_id, role_name, role_key (built-in key or null for a custom role), is_super_admin, organization (the one they work in; null = all organizations, super admins only), home_organization, organizations (those a super admin can switch to with the X-Org header), permissions and effective_permissions ({module: none|read|write}; effective = after organization / scope limits, what the console shows), scope {kind, ids, agent_count} and limited. v9.17.0 adds deployment {mode: onprem|saas|tenant, company_slug}. Raises 404 if the user row no longer exists.  
Access: admin.  

**`PUT /api/v1/me`** — Updates the signed-in user's display name and/or display time zone (body fields name, timezone; a field left out is unchanged, timezone "" clears the preference so the browser's zone is used), writes a me.update audit entry and returns the updated profile. Raises 422 for a timezone that is not an IANA zone name (e.g. "Asia/Kolkata") and 404 if the user row no longer exists.  
Access: signed-in user.  
Parameters: body: `name?`: string; `timezone?`: string  

**`GET /api/v1/me/dashboard`** — Returns the signed-in user's saved widget layout for the given board (query parameter board, default home), or null when none has been saved.  
Access: signed-in user.  
Parameters: `board` (query, string, default home)  

**`PUT /api/v1/me/dashboard`** — Creates or replaces the signed-in user's widget layout for the given board (query parameter board, default home) and returns the stored layout. Raises 422 when more than 60 widgets are submitted.  
Access: signed-in user.  
Parameters: `board` (query, string, default home); body: `version?`: integer; `widgets?`: object[]; `settings?`: object  

**`PUT /api/v1/me/password`** — Changes the signed-in user's password after verifying the current one and validating the new one against the password policy (422), then writes a me.password audit entry. Raises 401 and records a failure audit entry when the current password is wrong.  
Access: signed-in user.  
Parameters: body: `current_password`: string; `new_password`: string  

**`GET /api/v1/overview/summary`** — Returns a single summary for the widget board: agent counts by status and OS plus recent agents, alert counts by severity, recent alerts and top rules, per-hour event totals across the five event tables, latest capacity sample per agent, and compliance verdict/deviation/patch counts. Query parameter hours sets the look-back window (default 24). v9.3: everything is limited to the caller's organization and agent scope; fleet-wide control verdicts are left out (empty) for users limited to part of the agents; detections muted by the Events allowlist are not counted.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24)  

### Syslog / firewalls

**`GET /api/v1/syslog/events`** — Lists firewall events from the last `hours` newest first and paged, filtered by `event_type`, `action`, `vendor`, sending device `source_ip`, an `ip` matching either source or destination, and a case-insensitive substring `q` of the raw log line.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24); `event_type` (query, string); `action` (query, string); `vendor` (query, string); `source_ip` (query, string); `ip` (query, string); `q` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`GET /api/v1/syslog/overview`** — Returns firewall-event KPIs for the last `hours`: totals by type, action, vendor, direction and device, an allowed/denied/threat timeline (per minute up to 1 h, otherwise per hour), top blocked sources, destinations, blocked ports, rules and apps, the 15 latest threats, byte totals, source counts and listener stats.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24)  

**`POST /api/v1/syslog/repair-timestamps`** — Re-dates firewall events stored before v8.8 with a wrong timestamp (classic syslog from devices in a zone east of UTC, e.g. IST, was read as UTC and then moved back one year). Re-parses each affected row's raw line with its receive time and the device's configured time zone. `dry_run=true` (default) only counts; `dry_run=false` rewrites the rows (delete + re-insert, TimescaleDB-safe) and writes an audit entry. Admin only. The API also runs this once automatically at start-up.  
Access: admin.  
Parameters: `dry_run` (query, boolean, default True) — count only, change nothing  

**`GET /api/v1/syslog/setup/{vendor}`** — Returns a copy-paste configuration snippet that points a firewall of the given vendor (cisco_asa, cisco_ftd, paloalto, fortigate, checkpoint, sonicwall, generic rsyslog) at this server's syslog listener, filled in with the server host and UDP/TCP ports; 404 for an unknown vendor.  
Access: signed-in user.  
Parameters: `vendor` (path, string)  

**`GET /api/v1/syslog/sources`** — Lists every syslog source (registered firewalls and auto-registered pending senders) ordered by status then name, with all stored fields such as vendor, IP, site, coordinates and event totals.  
Access: signed-in user.  

**`POST /api/v1/syslog/sources`** — Registers a syslog source (admin only) by name, vendor and IP; if a source with that IP already exists (for example auto-registered as pending) it is updated and marked active once it has sent events instead. Reloads the listener's source table and audits a new registration. 422 for an unknown vendor.  
Access: admin.  
Parameters: body: `name`: string; `vendor?`: string; `ip`: string; `site?`: string; `lat?`: number; `lng?`: number; `enabled?`: boolean; `notes?`: string; `timezone?`: string — IANA zone of the device clock, e.g. Asia/Kolkata; empty = infer  

**`DELETE /api/v1/syslog/sources/{source_id}`** — Deletes a syslog source (admin only), reloads the listener's source table and writes an audit entry; 404 if the source does not exist.  
Access: admin.  
Parameters: `source_id` (path, integer)  

**`PUT /api/v1/syslog/sources/{source_id}`** — Replaces a syslog source's settings (admin only) — name, vendor, IP, site, coordinates, enabled, notes — promoting a pending enabled source to active once it has events, then reloads the listener's source table and writes an audit entry. 404 if unknown, 422 for an unknown vendor.  
Access: admin.  
Parameters: `source_id` (path, integer); body: `name`: string; `vendor?`: string; `ip`: string; `site?`: string; `lat?`: number; `lng?`: number; `enabled?`: boolean; `notes?`: string; `timezone?`: string — IANA zone of the device clock, e.g. Asia/Kolkata; empty = infer  

**`GET /api/v1/syslog/sources/{source_id}/lines`** — Returns the most recent raw lines received from one syslog source with how each was classified (event type, action, parsed time), so an operator can see what an unknown sender is and why lines are counted as parse errors. 404 if the source does not exist.  
Access: signed-in user.  
Parameters: `source_id` (path, integer); `limit` (query, integer, default 20)  

**`GET /api/v1/syslog/status`** — Returns the syslog listener's live statistics, whether syslog ingest is enabled, and the list of supported vendor ids with their display labels.  
Access: signed-in user.  

**`POST /api/v1/syslog/test`** — Push one line through the real pipeline (parse → store) as if it came from `from_ip`. Handy to validate a vendor format before pointing a firewall here. Returns the parsed result immediately.  
Access: admin.  
Parameters: body: `line`: string; `from_ip?`: string  

### XDR

**`GET /api/v1/xdr/connections`** — Builds the live-map arcs for the last `minutes`: merges endpoint network events and firewall events (up to `limit` rows), aggregates them per remote IP and direction, geolocates the remote IPs, anchors each arc at the syslog source's or HQ coordinates, and returns up to 600 arcs, per-country totals and overall inbound/outbound/denied counts. v8.8: an arc whose remote address is on the active blocklist carries `blocked` — the entry, its direction and scope, whether it applies to the arc's direction, connections seen after the block (`attempts_after_block`), attempts the agent's firewall dropped (`dropped`) and the agent's enforcement status; totals add blocked arcs/attempts and `blocked_unlocated` lists blocked arcs that could not be geolocated. v9.3: only the caller's agents; firewall rows only for users who see the whole Default organization.  
Access: signed-in user.  
Parameters: `minutes` (query, integer, default 15); `limit` (query, integer, default 5000)  

**`GET /api/v1/xdr/country/{cc}`** — Everything XDR saw for one country (ISO code; `??` is not accepted for blocking) in the last `minutes`: inbound/outbound/denied/bytes totals, a per-minute (or 5/15/60-minute) in/out timeline, the agents and firewalls involved, the processes (agent → process) that talked to it, every remote IP with city, ports, agents and blocklist state, top ports, the blocklist entries that cover its IPs, attempts the agents' firewalls dropped for those IPs, and the WAF sites that geo-block the country. Geolocation uses the same cache/database as the map; IPs not yet located are not counted. v9.3: connections of the caller's agents only (firewalls for users who see the whole Default organization).  
Access: signed-in user.  
Parameters: `cc` (path, string); `minutes` (query, integer, default 60)  

**`POST /api/v1/xdr/country/{cc}/block`** — Blocks a country where that is enforceable: every public IP of that country XDR saw in the last `minutes` goes on the blocklist with the chosen `direction` and `scope` (source `country:<CC>`), so the endpoint agents drop it, and with `waf_geo_block` the country is also added to every protected site's geo-block list (inbound web traffic only). Endpoints cannot block a whole country's address space, so the answer says how many IPs were blocked; addresses already on the blocklist keep their own direction and scope (`already_blocked`). 400 for an unknown code or when no new IP of that country was seen.  
Access: signed-in user.  
Parameters: `cc` (path, string); body: `direction?`: string — inbound | outbound | both (default both); `scope?`: string — all | groups | agents | none (default all); `scope_groups?`: string[]; `scope_agents?`: string[]; `minutes?`: integer — window whose observed IPs are blocked; `waf_geo_block?`: boolean — also geo-block the country on every protected WAF site; `reason?`: string  

**`POST /api/v1/xdr/country/{cc}/unblock`** — Undoes a country block: releases every blocklist entry created by it (source `country:<CC>`) on the endpoints and gateways and removes the country from the WAF sites' geo-block lists; the agents receive their new lists. 404 when nothing is blocked for that country.  
Access: signed-in user.  
Parameters: `cc` (path, string)  

**`GET /api/v1/xdr/desktop/{agent_name}`** — One desktop (agent) for the drill-down: the agent's facts (machine name, addresses and their subnets, OS, version, group, online, last seen), risk and alerts, logged-on users and the login history (auth events), the process history telemetry saw (Kill / Trace / Block targets, as GET /response/processes), listening ports and network connections (remote address and port, process, bytes, denied, the remote agent when it is one), the installed software stored from the agent's last `software_list` answer (with the executables, their sha256 when telemetry saw it, and the software blocks that already cover them) — or, until then, the installed packages / updates the patch collector reported (`patch_packages`) — the patch summary and the software blocks in this agent's scope. Live processes and a software refresh are separate calls. 404 for an unknown agent.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `hours` (query, integer, default 24)  

**`GET /api/v1/xdr/desktop/{agent_name}/live`** — Asks the agent for its live process list (`process_list` over MQTT, agents 9.3+): pid, parent, name, executable, user, start time (create_time for a safe Kill), CPU %, memory, status, command line, listening ports and open connection count per process, and the users logged on to the machine right now. Never an HTTP error for an agent that cannot answer: `live_error` says why (offline, older than 9.3, MQTT down) and the console falls back to the process history. 404 for an unknown agent.  
Access: signed-in user.  
Parameters: `agent_name` (path, string)  

**`POST /api/v1/xdr/desktop/{agent_name}/software/refresh`** — Asks the agent for its installed software (`software_list` over MQTT, agents 9.3+): Windows programs from the Uninstall registry keys (64-bit, 32-bit and every loaded user hive — name, version, publisher, install folder and date, the program files it ships), Linux packages from rpm or dpkg (with the executables in bin / sbin folders). The answer replaces the stored inventory of that agent (`desktop_software`) and the refresh is audited (`xdr.desktop.software_refresh`). An agent that cannot answer keeps its previous inventory and the reason is stored and returned (`error`, HTTP 200). Admin or analyst; 404 for an unknown agent.  
Access: restricted role.  
Parameters: `agent_name` (path, string)  

**`GET /api/v1/xdr/desktops`** — The XDR Desktops list: every enrolled agent with machine name, the users who logged on interactively or over SSH in the window (successful logons from the auth collector; machine and service accounts left out), OS and release, IP addresses, online state, agent version, alerts in the window and the risk derived from them (level from the highest alert severity: 5 critical, 4 high, 3 medium, 1-2 low, none without alerts), last seen and agent group. Filters `q`, `online`, `os`, `group`, `risk`; `summary` counts the whole fleet and the filter choices (`groups`, `os_families`). `format=csv` downloads the filtered list (columns agent_name, host_name, users, os, ips, online, status, agent_version, alerts_24h, risk, last_seen, group). v9.3: only the agents of the caller's organization and scope.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24) — window for logged-on users and alerts; `q` (query, string) — agent, machine, IP, OS, group or user; `online` (query, string) — online | offline; `os` (query, string) — windows | linux (substring of the OS); `group` (query, string); `risk` (query, string) — none | low | medium | high | critical; `format` (query, string, default json) — json | csv  

**`GET /api/v1/xdr/file`** — One file, by `path` and/or `sha256` (optionally on one `agent`), over the last `hours`: which agents have it (file events, runs as a process, who wrote it, who ran it, the paths and hashes seen there, last seen), the ordered timeline of file events (created / modified / renamed / deleted, with old path and hash) and process starts of that executable, the software blocks that match it, the safety check (RADIS-Agent / system-critical) and — when the threat area has a verdict for the hash — `threat_verdict`. 400 when neither path nor sha256 is given. v9.3: agents and timeline events of the caller's organization / scope only.  
Access: signed-in user.  
Parameters: `path` (query, string); `sha256` (query, string); `agent` (query, string); `hours` (query, integer, default 168)  

**`GET /api/v1/xdr/flows`** — Returns a CIDR-to-CIDR flow graph for the Sankey view over the last `minutes` (up to 50,000 merged agent and firewall events): source and destination IPs are rolled up to `prefix` (private) or `public_prefix` (public) networks, and the top `max_links` links by count are returned as nodes, links and a table with denied counts, bytes and top ports. v9.3: limited to the caller's agents (firewall rows only for the whole Default organization).  
Access: signed-in user.  
Parameters: `minutes` (query, integer, default 60); `prefix` (query, integer, default 24); `public_prefix` (query, integer, default 16); `max_links` (query, integer, default 40)  

**`GET /api/v1/xdr/port/{port}`** — Port drill-down over the last `hours` (optionally one host: `ip`, e.g. 10.0.1.237 for 10.0.1.237:7001). `listeners`: the agents whose network collector saw the port in LISTEN state (process, executable, user, pid, local address) — agents that accepted connections on it without a LISTEN row are listed with `inferred: true`. `connections`: who connects to it, one row per source / destination / process / observer (endpoint agent or firewall syslog) with connections, bytes, denied counts and first / last seen; agents on either end carry their machine name. `timeline` (connections / denied per bucket), `alerts` that name the port (":7001", "port 7001"), the well-known `service` name and `block`: endpoint port blocking is NOT supported by the agents' enforcer (`endpoint_port_block.supported` false with the reason), so the block options are the source addresses (`source_ips`, for an inbound address block on the listeners), the listening agents (for a software block of the listener) and host firewall `commands` per OS with the shell they run in. 400 for a bad port or address.  
Access: signed-in user.  
Parameters: `port` (path, integer); `ip` (query, string) — narrow to this host's port; `hours` (query, integer, default 24)  

**`GET /api/v1/xdr/process`** — One program on one agent over the last `hours`: identity from process telemetry (paths, sha256, command lines, users, run count), every remote address it talked to (direction, connections, bytes, ports, country, blocklist state), the software blocks that match it with this agent's enforcement, the enforcement events (killed, blocked start, blocked connection) and the IP-block attempts the firewall dropped for it, and how many other agents ran the same sha256. v9.3: 403 for an agent outside the caller's organization / scope (the guard checks agent_name); the other-agents count only counts agents the caller can see.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `process_name` (query, string, required); `process_executable` (query, string); `hours` (query, integer, default 24)  

**`GET /api/v1/xdr/subnet`** — Subnet drill-down over the last `hours`: every host seen inside it (enrolled agents with machine name and online state — also agents without traffic — and unknown hosts), traffic in / out / internal with bytes and denied counts, top talkers, outside peers (with country / city for public addresses), top ports with service names, a timeline, alerts on agents inside it or naming an address inside it, geolocation of public ranges, the active blocklist entries that cover it or sit inside it, and `block_preview` for "Block subnet": agents inside, hosts seen, address count, RADIS server addresses inside (protected on the agents) and warnings. Merges endpoint network events and firewall syslog. IPv4 /8 or narrower, IPv6 /32 or narrower; 400 otherwise.  
Access: signed-in user.  
Parameters: `cidr` (query, string, required) — e.g. 10.0.1.0/24 (host bits are cleared); `hours` (query, integer, default 24)  

**`GET /api/v1/xdr/summary`** — Returns header counters for the last `minutes`: endpoint network events, firewall events, firewall denied (deny/drop/reset) and threat events, and security alerts last seen in the window. v9.3: counts of the caller's agents only; firewall counts are 0 for users who do not see the whole Default organization; detections muted by an Events allowlist entry are not counted.  
Access: signed-in user.  
Parameters: `minutes` (query, integer, default 60)  

### Network devices

**`GET /api/v1/netmon/devices`** — Lists every monitored router/switch ordered by name with its latest poll sample (reachable, latency, CPU, memory, interfaces up/down); stored secrets appear only as set/unset flags. Also reports whether SNMP and SSH support are installed on the server.  
Access: signed-in user.  

**`POST /api/v1/netmon/devices`** — Adds a network device to monitor (admin only) with its SNMP v2c/v3 and optional SSH settings; community strings, keys and passwords are stored encrypted, and an audit entry is written. 422 for an unknown vendor, 409 if a device with the same host already exists.  
Access: admin.  
Parameters: body: `name`: string; `host`: string; `vendor?`: string; `role?`: string; `site?`: string; `lat?`: number; `lng?`: number; `enabled?`: boolean; `snmp_version?`: string; `snmp_port?`: integer; `snmp_community?`: string; `snmp_user?`: string; `snmp_auth_key?`: string; `snmp_priv_key?`: string; `snmp_auth_proto?`: string; `snmp_priv_proto?`: string; `ssh_enabled?`: boolean; `ssh_port?`: integer; `ssh_user?`: string; `ssh_password?`: string  

**`DELETE /api/v1/netmon/devices/{device_id}`** — Removes a monitored network device (admin only) and writes an audit entry; 404 if it does not exist.  
Access: admin.  
Parameters: `device_id` (path, integer)  

**`PUT /api/v1/netmon/devices/{device_id}`** — Replaces a network device's settings (admin only); secrets left blank keep their stored values, supplied ones are re-encrypted, and an audit entry is written. 404 if unknown, 422 for an unknown vendor.  
Access: admin.  
Parameters: `device_id` (path, integer); body: `name`: string; `host`: string; `vendor?`: string; `role?`: string; `site?`: string; `lat?`: number; `lng?`: number; `enabled?`: boolean; `snmp_version?`: string; `snmp_port?`: integer; `snmp_community?`: string; `snmp_user?`: string; `snmp_auth_key?`: string; `snmp_priv_key?`: string; `snmp_auth_proto?`: string; `snmp_priv_proto?`: string; `ssh_enabled?`: boolean; `ssh_port?`: integer; `ssh_user?`: string; `ssh_password?`: string  

**`POST /api/v1/netmon/devices/{device_id}/backup`** — Takes a configuration backup of the device now (admin only) through the poller, recorded as a manual snapshot by the calling user, writes an audit entry and reports whether the config changed since the last snapshot. 404 if unknown, 502 if the backup fails.  
Access: admin.  
Parameters: `device_id` (path, integer)  

**`GET /api/v1/netmon/devices/{device_id}/config-diff`** — Returns a unified diff (3 lines of context) between two of the device's configuration snapshots, `a` (older) and `b` (newer), with counts of added and removed lines; 404 if either snapshot is not found.  
Access: signed-in user.  
Parameters: `device_id` (path, integer); `a` (query, integer, required) — older snapshot id; `b` (query, integer, required) — newer snapshot id  

**`GET /api/v1/netmon/devices/{device_id}/configs`** — Lists a device's configuration snapshots newest first (id, time taken, SHA-256, size, trigger, who took it) without the configuration text itself.  
Access: signed-in user.  
Parameters: `device_id` (path, integer)  

**`GET /api/v1/netmon/devices/{device_id}/configs/{config_id}`** — Returns the full configuration text of one snapshot belonging to the device, with its time taken and SHA-256; 404 if the snapshot does not exist for that device.  
Access: signed-in user.  
Parameters: `device_id` (path, integer); `config_id` (path, integer)  

**`GET /api/v1/netmon/devices/{device_id}/metrics`** — Returns a device's poll samples from the last `hours` in time order (reachable, latency, CPU, memory, interfaces up/down) plus the interface table from the most recent sample that has one.  
Access: signed-in user.  
Parameters: `device_id` (path, integer); `hours` (query, integer, default 24)  

**`POST /api/v1/netmon/devices/{device_id}/poll`** — Polls a device over SNMP right now (admin only), stores the sample as a new metrics row, updates the device's last-polled time and status (degraded if any interface is down, else up) and returns the sample. 503 if pysnmp is not installed, 404 if unknown, 502 if the poll fails.  
Access: admin.  
Parameters: `device_id` (path, integer)  

**`GET /api/v1/netmon/overview`** — Returns fleet KPIs for network monitoring: device totals by status, how many have SSH enabled, the 10 most recent configuration snapshots with their device name, and whether SNMP/SSH support is installed.  
Access: signed-in user.  

### Agent components

**`GET /api/v1/agent-components`** — Lists the databases, caches, app servers and web servers attached to an agent (from its stored credentials and web-inspect configs) with each one's status (healthy/degraded/critical/stopped/paused/ unknown), version, headline metrics, top issues and last-seen time, read from stored telemetry so it works while the agent is offline.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required)  

### Agent health

**`GET /api/v1/agent-health`** — The agent's own footprint from its last resource snapshot: `agent_cpu_percent` (% of the whole machine), `agent_cpu_core_percent` (% of one core), `agent_cpu_breakdown` ({collector: % of one core}, with display labels in `labels`), `agent_throttled` (null, or the CPU-budget step the agent is at and what it reduced), `agent_rss_mb`, `agent_num_threads`, `agent_events_per_min`, `agent_cpu_budget_percent`, `cpu_count` and `timestamp`; plus `history` — the last `points` snapshots as [{t, core_percent, machine_percent, throttled_level}] oldest first — and the agent's version / OS from its enrolment row (`agent_version` is the OS version the agent reported, `os` the platform). `snapshot` is null when the agent has never sent one (the panel then says so). `supports_breakdown` is false for agents older than 8.9 (they send agent_cpu_percent only).  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `points` (query, integer, default 30)  

**`POST /api/v1/agent-health/profile`** — Asks the agent over MQTT to profile itself for `seconds` (2–60, default 10): it answers with the per-collector CPU breakdown over that window (% of one core and of the machine), its per-thread percentages, the hottest thread / collector and the 30 hottest functions of that thread (sampled every 5 ms: function, file:line, self and total samples, self %), plus its current `throttled` state. The agent's reply is returned unchanged under `profile`; 504 when the agent does not answer within seconds + 20 s (offline, or older than 8.9 — then it replies with "unsupported command").  
Access: signed-in user.  
Parameters: body: `agent_name`: string; `seconds?`: number  

### Agent activity

**`GET /api/v1/agents/{agent_name}/activity`** — The agent's telemetry of the last `hours`, by category and folded into groups of the same kind (process name + path, remote address + port, DNS name, file path, user + source + outcome, USB device): events, high / critical count, first / last seen, the users / processes / actions seen and what the console can do with each group (`actions.allow` = allowlist matchers for this agent, `actions.block` = how to block it, `actions.kill`). At most 200 groups per category, newest first (`truncated` says when there are more). 404 for an unknown agent, 403 outside the caller's scope.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `hours` (query, integer, default 24); `category` (query, string) — one category only (process, network, dns, file, authentication, usb)  

**`GET /api/v1/agents/{agent_name}/activity/events`** — Drill-down of one activity group: its newest events (up to `limit`) with every field the agent sent for that kind (pid, command line, addresses, bytes, hashes ...) and the counts per action / severity / user / pid / process in the window. The group is named by the query parameters of its key (see the module docstring); a missing parameter means "empty". 400 for an unknown category or a non-numeric port, 404 for an unknown agent, 403 outside the caller's scope.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `category` (query, string, required); `hours` (query, integer, default 24); `limit` (query, integer, default 100)  

### WAF front door

**`GET /api/v1/waf/frontdoor/cloud-options`** — v9.7.2 - the live lists of one cloud account for the node template, so the form offers choices instead of asking for ids (admin). Linode: `regions` (id, label, whether the Metadata service and NodeBalancers are available there), `types` (plans with at least 2 vCPU / 4 GB, with the monthly price), `images` (with cloud-init), `firewalls`, `nodebalancers` (each with its port configs) and `ssh_keys` of the token's user; a list the token may not read is empty and its reason is in `errors`. Other providers answer `supported: false` (their fields stay text). Read-only calls with the account's stored credential; nothing secret is returned. 404 for an unknown account.  
Access: admin or analyst.  
Parameters: `account_id` (query, integer, required)  

**`POST /api/v1/waf/frontdoor/enable-ha`** — Enable HA with AWS / Azure / Google Cloud nodes in one step (admin): creates an active-active group, saves its front door (your cloud load balancer, the RADIS LB pair or DNS only) and the node template with the same rules as the Front door tab, starts `count` node jobs (confirm=true — the cloud bills the VMs) and, for the LB pair with lb_nodes=true, registers the primary and backup LB nodes and returns their one-line installers. All or nothing: on any 400 / 409 nothing is created. Audited as waf.ha.enable. 409 for a duplicate group name, 404 for unknown sites.  
Access: admin or analyst.  
Parameters: body: `name`: string; `description?`: string; `all_sites?`: boolean; `site_ids?`: integer[]; `front_door?`: string — cloud_lb | lb_pair | dns; `cloud`: CloudIn; `dns_provider_id?`: integer; `dns_failover?`: object; `lb_pair?`: object; `count?`: integer — WAF node VMs to create now; `confirm?`: boolean — required when count > 0: the cloud bills the VMs; `lb_nodes?`: boolean — lb_pair: also register the primary and backup LB nodes (one-line installers); `installer_hours?`: number  

**`GET /api/v1/waf/frontdoor/groups/{gid}`** — A group's front door: the saved / effective mode, the cloud (provider, account, template — nothing secret: templates hold ids and an SSH public key only), the accounts it can use (Cloud monitoring accounts of AWS / Azure / Google Cloud), the template fields per provider, the DNS provider + failover settings and last state, the LB pair status (LB nodes, upstream WAF nodes, PROXY-protocol sources) and the Oracle Cloud NLB when there is one. 404 for an unknown group.  
Access: signed-in user.  
Parameters: `gid` (path, integer)  

**`PUT /api/v1/waf/frontdoor/groups/{gid}`** — Saves the front door (admin). Validates: the mode; for an AWS / Azure / Google Cloud cloud the account (must exist and be of that provider), the full node template (cloudmon field rules in cloud/multicloud.validate_template) and the RADIS URL the VMs reach; dns needs an existing DNS provider, failover TTL 1-86400 s and 1-10 checks; lb_pair a virtual IP and a VRRP router id 1-255. Switching to lb_pair answers which WAF nodes must be re-run with --proxy-protocol. Audited as waf.frontdoor.save. 400 with the field and the reason, 404 for an unknown group.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `front_door`: string — cloud_lb | lb_pair | dns | vip | none; `cloud?`: CloudIn; `dns_provider_id?`: integer — 0 = none; `dns_failover?`: object — {"enabled": true, "ttl": 60, "fail_checks": 2, "ok_checks": 2}; `lb_pair?`: object — {"vip": "10.0.0.100", "router_id": 52, "interface": "ens3"}  

**`POST /api/v1/waf/frontdoor/groups/{gid}/dns/check`** — DNS failover dry run for a dns-front-door group: each WAF node's health (why not), the addresses DNS would hold and how many records would change at the provider — nothing is applied and the failover counters are not advanced. 400 when the group's front door is not dns.  
Access: signed-in user.  
Parameters: `gid` (path, integer)  

**`POST /api/v1/waf/frontdoor/groups/{gid}/lb-nodes`** — Registers one RADIS LB pair node of the group (admin) and returns its one-line installer: any Linux server (2 vCPU / 2 GB is plenty) in the same network as the WAF nodes, run as root with the shared VRRP password in WAF_HA_AUTH_PASS. It installs the gateway with --role lb and the group's virtual IP (priority 150 primary / 100 backup, router id from the group's LB pair settings). 400 when the group's front door is not lb_pair or has no virtual IP; at most 2 LB nodes.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `priority?`: string — primary | backup; `hours?`: number; `control_url?`: string  

**`POST /api/v1/waf/frontdoor/groups/{gid}/nodes`** — Creates 1-4 AWS / Azure / Google Cloud node jobs from the group's template (admin; confirm=true because the provider bills the VMs). The jobs run in the background (WAF → Admin → Node jobs): preflight → VM → bootstrap → gateway online → your load balancer → done. 400 without confirm or a usable template / account / URL. Audited as waf.frontdoor.nodes.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `count?`: integer; `confirm?`: boolean  

**`POST /api/v1/waf/frontdoor/groups/{gid}/test`** — Preflight of the saved AWS / Azure / Google Cloud template with its account (admin): read-only calls that the subnet, image / pools / instance group are visible. Returns the checks (level ok | warn | error). 400 when the group has no such cloud.  
Access: admin or analyst.  
Parameters: `gid` (path, integer)  

**`GET /api/v1/waf/frontdoor/options`** — What WAF → Admin → Enable HA shows for AWS / Azure / Google Cloud before a group exists: the Cloud monitoring accounts of those clouds (id, name, provider, last test), the node template fields per provider (key, required, help), the provider and front door labels and the DNS providers. Nothing secret (accounts are listed by name only).  
Access: signed-in user.  

### AI & data flows

**`GET /api/v1/aiflows/blocks`** — Lists AI connection attempts the agents blocked (or, in observe mode, would have blocked) in the last `hours`, newest first up to `limit`, optionally filtered by `agent_name` and `action` (blocked/observed), with top-10 breakdowns by provider and by process over the whole window.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24); `agent_name` (query, string); `action` (query, string); `limit` (query, integer, default 200)  

**`GET /api/v1/aiflows/data-access`** — Workload → data-store edges. Two sources: the credential inventory (data stores monitoring is configured for, `observed: false`) and connections the agents actually observed in the last `hours` to well-known data-store ports (PostgreSQL 5432, MySQL 3306, Oracle 1521, MSSQL 1433, MongoDB 27017, Redis 6379, Elasticsearch 9200, Kafka 9092, SMB 445, …), with the programs, hit counts and last time seen (`observed: true`). Destination hostnames come from the agents' DNS cache when known.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24)  

**`GET /api/v1/aiflows/flows`** — Lists observed AI flows (agent, process, user, provider, remote host/IP/port, hits, bytes, first/last seen) newest first and paged, optionally filtered by `sanctioned`, `provider` and `agent_name`.  
Access: signed-in user.  
Parameters: `sanctioned` (query, boolean); `provider` (query, string); `agent_name` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 25)  

**`GET /api/v1/aiflows/overview`** — Returns AI usage KPIs for the last `hours` (providers seen, AI and shadow workloads, routes, new routes, hits, catalog size), a per-provider roll-up with its sanctioned flag and policy, and up to 50 recent routes to unsanctioned ("shadow") providers; based on the 500 most recent flows. `sources` says what the classifier can work with: how many provider IPs the server resolved (and when), how many agents sent connection events and how many sent DNS-cache hostnames in the window.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24)  

**`GET /api/v1/aiflows/providers`** — Returns the AI provider catalog ordered by name: each provider's vendor, category, known domains, sanctioned flag, global policy (allow/monitor/block), notes, and `resolved_ips` / `resolved_at` — how many current addresses the server resolved for its domains (connections are matched by IP).  
Access: signed-in user.  

**`PATCH /api/v1/aiflows/providers/{provider_id}`** — Changes one catalog provider's global policy (allow/monitor/block), sanctioned flag and/or notes; sanctioning a blocked provider switches it to allow. Bumps every workstation policy's version so enforcing agents fetch it on their next check-in and clears the classifier cache. 404 if unknown, 400 for a bad policy.  
Access: signed-in user.  
Parameters: `provider_id` (path, integer); body: `sanctioned?`: boolean; `policy?`: string; `notes?`: string  

**`POST /api/v1/aiflows/resolve`** — Resolves every catalog domain (plus api./www. for bare registrable domains) to its current public IP set from the API server now, stores the answers in ai_provider_ips (kept AI_IP_TTL_DAYS after last seen) and returns the summary: domains, resolved domains, distinct IPs, unresolved domains, duration. The same refresh runs every AI_IP_REFRESH_MINUTES in the background.  
Access: signed-in user.  

**`POST /api/v1/aiflows/scan`** — Re-classifies stored network events from the last `hours` (up to 50,000, DNS-cache events first) against the provider catalog — hostnames the agents resolved, then the provider IPs the server resolved (refreshed first if none are known) — creating or updating AI flow routes. Hit counts of routes that were already classified at ingest are added to again. Returns events scanned and routes touched.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24)  

**`GET /api/v1/aiflows/software-flow`** — What each program on a workstation talks to in the last `hours`, as program → destination edges: AI providers (from ai_flows, with how each route was matched), data stores (credential inventory plus observed outbound connections to well-known database ports, private addresses included) and other external servers (public destinations from network_events, named by the agent's DNS cache when known). One entry per agent (or only `agent_name`); at most `limit_programs` programs each.  
Access: signed-in user.  
Parameters: `agent_name` (query, string); `hours` (query, integer, default 24); `limit_programs` (query, integer, default 40)  

**`GET /api/v1/aiflows/workstations`** — Lists every agent with its AI enforcement mode (observe/enforce), policy version vs. the version the agent confirmed applying, blocked providers, override and allowed-process counts, and the number of blocked, observed and AI-route events in the last `hours`.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24)  

**`GET /api/v1/aiflows/workstations/{agent_name}`** — Returns one workstation's effective AI policy as the agent receives it (mode, version, per-provider rules with domains/IP prefixes/ports, allowed processes, blocked providers) plus its overrides, notes, what version the agent last applied and its 50 most recent block/observe events.  
Access: signed-in user.  
Parameters: `agent_name` (path, string)  

**`PUT /api/v1/aiflows/workstations/{agent_name}`** — Sets a workstation's AI policy (mode observe/enforce, per-provider overrides, allowed processes, notes), bumping its version when something changed, writing an audit entry and, unless `push` is false, sending it to the agent over MQTT (`ai_policy`, 20 s). 403 for non-admin/analyst, 404 unknown agent, 400 bad mode/provider.  
Access: admin.  
Parameters: `agent_name` (path, string); body: `mode?`: string; `overrides?`: object; `allowed_processes?`: string[]; `notes?`: string; `push?`: boolean  

**`POST /api/v1/aiflows/workstations/{agent_name}/push`** — Sends the workstation's current effective AI policy to the agent now over MQTT (`ai_policy` command, 20 s timeout), records the version and firewall-rule detail the agent reports back, and returns that reply; 504 if the agent does not answer (it applies the policy when it reconnects).  
Access: signed-in user.  
Parameters: `agent_name` (path, string)  

### WAF

**`GET /api/v1/waf/acme/preflight`** — Resolve the name and fetch a probe token through http://<domain>/.well-known/acme-challenge/ — exactly what the CA will do.  
Access: signed-in user.  
Parameters: `domain` (query, string, required)  

**`GET /api/v1/waf/audit`** — Admin audit trail of WAF changes, newest first: who (email, role, source IP) changed what (action waf.*, target, request details, success/failure) — sites, policies, rules, proxy records, redirects, certificates, routing, gateways and groups, blocks. Filter by actor, outcome and time (hours, or since/until ISO 8601; default last 7 days); q searches actor, action and target. Raises 400 for an invalid date.  
Access: signed-in user.  
Parameters: `q` (query, string) — search actor, action, target; `actor` (query, string); `outcome` (query, string); `hours` (query, number); `since` (query, string); `until` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`POST /api/v1/waf/block`** — Block from any drill-down or the bulk editor: one value or many (IPs, CIDR ranges, countries, paths, categories) on one site or every site. For IPs, `direction` (inbound/outbound/both) and `scope` (all/groups/agents/none) also set what the endpoint agents enforce; the new lists are pushed to them. v9.1: blocked IPs are also pushed to the antivirus connectors that can block an IP.  
Access: admin or analyst.  
Parameters: body: `target`: string — ip | country | path | kind; `value?`: string; `values?`: string[] — several IPs / CIDRs / countries / paths at once; `site_id?`: integer; `reason?`: string; `direction?`: string — inbound | outbound | both (default both); `scope?`: string — all | groups | agents | none (default all); `scope_groups?`: string[]; `scope_agents?`: string[]  

**`GET /api/v1/waf/certificates`** — Lists TLS certificates with their site, newest first per site; site_id narrows the list to one site.  
Access: signed-in user.  
Parameters: `site_id` (query, integer)  

**`POST /api/v1/waf/certificates/acme`** — Creates a pending ACME (Let's Encrypt or any https:// directory) order for the domains and starts issuance in the background, reusing an existing ACME account for the same CA and e-mail. Raises 400 for wildcards with http-01, an invalid directory or e-mail, and 404 for an unknown site.  
Access: admin or analyst.  
Parameters: body: `site_id?`: integer; `domains?`: string[]; `email`: string; `directory?`: string — letsencrypt | letsencrypt-staging | https://… (any ACME CA); `challenge?`: string; `auto_renew?`: boolean  

**`POST /api/v1/waf/certificates/self-signed`** — Generates a self-signed certificate for the given domains (or the site's hostname), stores it and makes it the site's active certificate. Raises 404 for an unknown site and 400 on invalid domains.  
Access: admin or analyst.  
Parameters: body: `site_id?`: integer; `domains?`: string[]; `days?`: integer; `key_type?`: string  

**`POST /api/v1/waf/certificates/sweep`** — Run the renewal / expiry-alert sweep immediately (it also runs every 6 h).  
Access: admin or analyst.  

**`POST /api/v1/waf/certificates/upload`** — Validates an uploaded certificate, private key and CA bundle (PEM, DER, PKCS#7 or PFX) and stores it with the key encrypted; with dry_run only the check result is returned, and activate (default) makes it the site's live certificate. Raises 400 on invalid material, 404 for an unknown site and 413 for files over 256 KB.  
Access: admin or analyst.  
Parameters: body: `site_id?`: integer; `name?`: string; `cert_pem?`: string; `key_pem?`: string; `chain_pem?`: string; `cert_b64?`: string; `key_b64?`: string; `chain_b64?`: string; `pfx_b64?`: string; `passphrase?`: string; `activate?`: boolean; `dry_run?`: boolean  

**`DELETE /api/v1/waf/certificates/{cert_id}`** — Deletes a certificate. Raises 404 when it is unknown and 409 when it is the active certificate of a site with TLS on.  
Access: admin or analyst.  
Parameters: `cert_id` (path, integer)  

**`GET /api/v1/waf/certificates/{cert_id}`** — Returns one certificate with its site details. Raises 404 when the certificate is unknown.  
Access: signed-in user.  
Parameters: `cert_id` (path, integer)  

**`PATCH /api/v1/waf/certificates/{cert_id}`** — Changes a certificate's display name and/or auto_renew flag. Raises 404 when the certificate is unknown.  
Access: admin or analyst.  
Parameters: `cert_id` (path, integer); body: `name?`: string; `auto_renew?`: boolean  

**`POST /api/v1/waf/certificates/{cert_id}/activate`** — Makes a certificate the live one for its site (earlier active ones become replaced), optionally binding it to site_id first. Raises 404 for an unknown certificate or site, 409 when it is unissued or expired and 400 when it does not cover the site's hostname.  
Access: admin or analyst.  
Parameters: `cert_id` (path, integer); `site_id` (query, integer)  

**`GET /api/v1/waf/certificates/{cert_id}/download`** — Downloads a certificate's public parts as PEM; part selects cert, chain or fullchain (default). Raises 404 when the certificate is unknown or not issued yet. Private keys are never returned.  
Access: signed-in user.  
Parameters: `cert_id` (path, integer); `part` (query, string, default fullchain)  

**`POST /api/v1/waf/certificates/{cert_id}/renew`** — Creates a successor ACME certificate with the same names, account and challenge type and starts issuing it. Raises 404 when the certificate is unknown and 409 when it is not an ACME certificate.  
Access: admin or analyst.  
Parameters: `cert_id` (path, integer)  

**`POST /api/v1/waf/certificates/{cert_id}/retry`** — Re-runs a failed or stalled ACME order from scratch in the background. Raises 404 when the certificate is unknown and 409 when it is not an ACME certificate in failed or awaiting_dns state.  
Access: admin or analyst.  
Parameters: `cert_id` (path, integer)  

**`POST /api/v1/waf/certificates/{cert_id}/verify-dns`** — Starts dns-01 validation for a certificate whose TXT records have been published. Raises 404 when the certificate is unknown and 409 when it is not awaiting DNS.  
Access: admin or analyst.  
Parameters: `cert_id` (path, integer)  

**`GET /api/v1/waf/config-warnings`** — Every configuration problem the gateways would hit, for banners in the console: per site the warnings of the bundle (custom rule or rate-limit path skipped, TLS on without an active certificate, geo block not enforced on a gateway without a GeoIP database, v9.6.3: a CAPTCHA that a gateway older than 9.6.3 does not ask …) and per gateway a rejected configuration (nginx -t output), a failed render or a missing GeoIP database. Builds the current bundle of every HA group (and of ungrouped gateways).  
Access: signed-in user.  

**`GET /api/v1/waf/drilldown`** — Everything behind one bar in the overview: who is sending it, where it lands, what they ask for, how much is already blocked — plus the policy state needed to offer the right containment buttons. For dim=country the value "unknown" selects events without a valid country (src_country NULL), and unknown_country_reason explains why they have none.  
Access: signed-in user.  
Parameters: `dim` (query, string, required) — kind|country|site|path|ip; `value` (query, string, required); `site_id` (query, integer); `hours` (query, integer, default 24)  

**`GET /api/v1/waf/drilldown/endpoint`** — The endpoint side of a drill-down (v9.5.5, split from /waf/drilldown so the WAF numbers show at once): processes on monitored agents that exchanged traffic with the source IPs of this slice (the 500 busiest), with their command line / hash / user, and files changed on those agents within 2 min before / 10 s after such a connection. Limited to 20 s of database time: when it runs out, timed_out=true and the lists are empty.  
Access: signed-in user.  
Parameters: `dim` (query, string, required) — kind|country|site|path|ip; `value` (query, string, required); `site_id` (query, integer); `hours` (query, integer, default 24)  

**`GET /api/v1/waf/events`** — Lists WAF attack events newest first with a total count, paged by page and page_size (default 25, max 200). Optional site_id, severity and kind (rule kind) filters narrow the result.  
Access: signed-in user.  
Parameters: `site_id` (query, integer); `severity` (query, string); `kind` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 25)  

**`POST /api/v1/waf/events/geo-backfill`** — One-off repair of stored WAF events without a usable country: invalid codes ('-', '', '??') become NULL, then up to `limit` distinct source IPs are resolved with the server-side lookup (cache → local GeoLite2 → online, about 60 s at most per call) and their rows updated. Returns the counts and how many IPs are left (call again to continue). Admin only. Same as `python -m waf_engine.geo_fill --backfill` on the server.  
Access: admin or analyst.  
Parameters: `limit` (query, integer, default 500)  

**`GET /api/v1/waf/events/{event_id}`** — Returns one WAF event in full plus context: whether its source IP is on the active blocklist, that IP's 30-day event count and up to 12 recent events, and the site rule of the same kind. Raises 404 when the event is unknown.  
Access: signed-in user.  
Parameters: `event_id` (path, integer)  

**`GET /api/v1/waf/gateway-groups`** — Lists the gateway HA groups with their mode (active_passive / active_active), virtual IP, sites (null = every proxied site), nodes and the group status (healthy / degraded / down / empty, whether all nodes run the same configuration version, which node holds the virtual IP); ungrouped nodes are listed separately.  
Access: signed-in user.  

**`POST /api/v1/waf/gateway-groups`** — Creates a gateway HA group (admin). Every node in the group receives the same configuration bundle (the group's sites; all proxied sites when all_sites or no site_ids). Writes an audit entry. Raises 400 for an invalid virtual IP or unknown site, 409 for a duplicate name and 422 when name is missing.  
Access: admin or analyst.  
Parameters: body: `name?`: string; `description?`: string; `mode?`: string; `virtual_ip?`: string; `site_ids?`: integer[]; `all_sites?`: boolean — true = every proxied site (site_ids ignored)  

**`DELETE /api/v1/waf/gateway-groups/{gid}`** — Deletes a gateway group (admin); its nodes stay registered, leave the group and serve every proxied site again from their next sync. Writes an audit entry. Raises 404 for an unknown group; 409 (v9.0) while the group has an OCI Network Load Balancer or node jobs in flight — delete / finish those first so nothing is left unmanaged in Oracle Cloud.  
Access: admin or analyst.  
Parameters: `gid` (path, integer)  

**`PATCH /api/v1/waf/gateway-groups/{gid}`** — Edits a gateway group (admin): name, description, mode, virtual IP, sites. Its nodes fetch the new bundle on their next sync. Writes an audit entry. Raises 404 for an unknown group, 400 for an invalid virtual IP or unknown site and 409 for a duplicate name.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `name?`: string; `description?`: string; `mode?`: string; `virtual_ip?`: string; `site_ids?`: integer[]; `all_sites?`: boolean — true = every proxied site (site_ids ignored)  

**`GET /api/v1/waf/gateway-logs`** — Gateway-side log entries shipped by the gateway agents, newest first: nginx error-log lines, upstream and certificate errors, config sync results (with the nginx -t output of a rejected configuration), reload failures, GeoIP and update notices; since v9.0 also kind "container" (the gateway container's own output, repeats folded: count with detail.first_ts / last_ts) and kind "connectivity" (one record per outage between a gateway and RADIS, with diagnosis and fix). Filter by gateway, kind, minimum level (error includes crit/alert/emerg) and time (hours, or since/until ISO 8601; default last 24 h), search text. Also returns counts per level and kind for the filtered window. Raises 400 for an invalid date.  
Access: signed-in user.  
Parameters: `gateway_id` (query, integer); `kind` (query, string); `level` (query, string) — minimum severity: error | warn | info; `q` (query, string) — text search in message and detail; `hours` (query, number); `since` (query, string); `until` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`GET /api/v1/waf/gateway/package`** — Downloads the gateway package (gateway/ folder as tar.gz: Dockerfile, agent, setup-waf.sh, update-gateway.sh, keepalived templates) for installing or manually updating a gateway node. Admin only. Raises 404 when this installation has no gateway folder.  
Access: admin or analyst.  

**`GET /api/v1/waf/gateway/preview`** — Builds the configuration bundle v8.9 gateways would run (version, rendered files including upstreams.json, warnings and a manifest saying which sites are served and why) with private key files redacted; group_id previews that HA group's bundle (its sites only). Creates missing default pools as a side effect. Raises 404 for an unknown group and 422 when the configuration fails the render self-check.  
Access: signed-in user.  
Parameters: `group_id` (query, integer)  

**`GET /api/v1/waf/gateways`** — Lists every registered WAF gateway with its live status (offline when not seen for 90 s), applied and served bundle versions with their times, sync state and last sync result, consecutive failures, last error, addresses, nginx and agent version (update_available when older than the package this server ships), GeoIP database state (geo_warning when geo blocking is configured but the node has no database), HA group and role, and stats.  
Access: signed-in user.  

**`POST /api/v1/waf/gateways`** — Registers a gateway (optionally straight into an HA group) and returns its token (shown once), the control URL and a docker run command. Only the token's SHA-256 is stored. Raises 409 when the name already exists and 404 for an unknown group.  
Access: gateway token.  
Parameters: body: `name`: string; `group_id?`: integer — HA group the node joins (optional)  

**`DELETE /api/v1/waf/gateways/{gid}`** — Removes a registered gateway. Raises 404 when the gateway is unknown.  
Access: gateway token.  
Parameters: `gid` (path, integer)  

**`PATCH /api/v1/waf/gateways/{gid}`** — Renames a gateway, sets the public IP addresses used by the proxy record DNS checks and/or moves it into an HA group (group_id 0 = no group; the node fetches the group's bundle on its next sync). Raises 404 when the gateway or group is unknown and 400 for an invalid address.  
Access: gateway token.  
Parameters: `gid` (path, integer); body: `name?`: string; `public_ips?`: string[] — public addresses this gateway is reachable at (for DNS checks); `group_id?`: integer — HA group id; 0 removes the node from its group  

**`GET /api/v1/waf/gateways/{gid}/logs/tail`** — Live tail of one gateway's WAF → Logs entries in the order RADIS received them (oldest first), for the console's "Live" view polling every few seconds. Without after_id: the newest `limit` entries of the last 24 h. With after_id: the entries received after that id — including entries a gateway uploads late from its persisted queue after an outage, which carry their original (older) time. Queries are bounded by time (TimescaleDB hypertable without an id primary key) and ordered by id. Optional kind, minimum level and text filters as in /waf/gateway-logs. Returns items, last_id (the cursor for the next call) and more (with after_id: true when `limit` entries were returned and more are waiting). Raises 404 for an unknown gateway and 400 for an unknown level.  
Access: signed-in user.  
Parameters: `gid` (path, integer); `after_id` (query, integer) — last id already shown; `limit` (query, integer, default 200); `kind` (query, string); `level` (query, string) — minimum severity: error | warn | info; `q` (query, string) — text search in message and detail  

**`POST /api/v1/waf/gateways/{gid}/rotate`** — Issues a new token for a gateway and returns it with the docker run command; the old token stops working and the gateway goes back to pending. Raises 404 when the gateway is unknown.  
Access: admin or analyst.  
Parameters: `gid` (path, integer)  

**`GET /api/v1/waf/geo/status`** — Where WAF event countries come from: which gateways have the GeoLite2 database, whether the server has a local database, the background resolver's queue, how many events have no country and the plain-language reason shown on 'Unknown'.  
Access: signed-in user.  

**`GET /api/v1/waf/overview`** — Returns the WAF dashboard for the last `hours` (default 24, max 720): KPIs (sites, enforcing, events, blocked, block rate), per-site event and block counts, events by rule kind, top 8 countries (events without a valid country are grouped as country "unknown" with unknown=true and unknown_country_reason explains why) and source IPs, and an hourly timeline. v9.0: every site carries `deployment` (live | partial | not_live | degraded | no_gateways summary, see /waf/sites/deployment) and `origin` (who owns the origin: site or routing), and `gateway_alerts` lists gateways that are offline or stalled with the sites not live there and the fix. A proxy record left DNS only by a deleted site of the same name is re-linked (Proxied) here too.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24)  

**`DELETE /api/v1/waf/pools/{pool_id}`** — Deletes a backend pool. Raises 404 when the pool is unknown, 400 for the default pool and 409 while any route forwards or canaries traffic to it.  
Access: admin or analyst.  
Parameters: `pool_id` (path, integer)  

**`PATCH /api/v1/waf/pools/{pool_id}`** — Updates a pool's servers and settings (health check and shared backend group included; 8.9). Raises 404 when the pool or backend group is unknown and 400 when renaming the default pool, on invalid values, or when the change would give a canary route two pools with different schemes.  
Access: admin or analyst.  
Parameters: `pool_id` (path, integer); body: `name?`: string; `servers?`: any[]; `lb_method?`: string; `health?`: object; `backend_group_id?`: integer — v8.9: use a shared backend group's origins/method/health; 0 = none; `host_header?`: string; `host_header_value?`: string; `verify_origin_cert?`: boolean; `sni_name?`: string; `health_path?`: string; `max_fails?`: integer; `fail_timeout_s?`: integer; `connect_timeout_s?`: integer; `read_timeout_s?`: integer  

**`DELETE /api/v1/waf/routes/{route_id}`** — Deletes a route. Raises 404 when the route is unknown.  
Access: admin or analyst.  
Parameters: `route_id` (path, integer)  

**`PATCH /api/v1/waf/routes/{route_id}`** — Updates a route's fields and re-validates the result; pool_id is cleared when the action is not forward. Raises 404 when the route is unknown and 400 when the result is invalid.  
Access: admin or analyst.  
Parameters: `route_id` (path, integer); body: `name?`: string; `enabled?`: boolean; `position?`: integer; `match?`: object; `action?`: string; `pool_id?`: integer; `options?`: object  

**`DELETE /api/v1/waf/rules/{rule_id}`** — Deletes a custom rule. Raises 404 when the rule is unknown and 400 for managed or traffic rules, which are switched off rather than deleted.  
Access: signed-in user.  
Parameters: `rule_id` (path, integer)  

**`PATCH /api/v1/waf/rules/{rule_id}`** — Changes a rule's action, enabled flag and/or config; the config is validated and normalised for the rule's kind. Raises 404 when the rule is unknown and 400 on an invalid action or config.  
Access: signed-in user.  
Parameters: `rule_id` (path, integer); body: `action?`: string; `enabled?`: boolean; `config?`: object  

**`GET /api/v1/waf/sites`** — Lists every protected WAF site ordered by name, each with `origin` (managed_by site | routing, the servers the gateways use) and `deployment` (v9.0: live | partial | not_live | degraded | no_gateways with label, served/total gateways and the reason — see /waf/sites/deployment). Creates a missing proxy host record (WafHosts) for any site that has none, and re-links a record left DNS only by a deleted site of the same name.  
Access: signed-in user.  

**`POST /api/v1/waf/sites`** — Onboards a protected site and installs the managed baseline policy (seven managed rules plus disabled rate-limit, geo-block and IP ACL rules) and a proxied host record (a record left DNS only by a deleted site of the same name is switched back to Proxied and linked). Certificate (v9.0): `certificate_id` binds and activates that certificate (same rules as PATCH); without it an unbound library certificate that covers the hostname (issued, not expired, with key; wildcards included) is attached and activated — the one expiring last. Returns the site with `messages` (what was attached / re-linked), `warnings` and `deploy_since` for GET /waf/sites/{id}/deployment?since=. Admin only; audited as waf.site.create. Raises 400 on an invalid mode, hostname or upstream, 409 when the hostname already exists or the chosen certificate is unusable / live for another site.  
Access: admin or analyst.  
Parameters: body: `name`: string; `hostname`: string; `upstream?`: string; `mode?`: string; `tls?`: boolean; `owner?`: string; `notes?`: string; `certificate_id?`: integer — v9.0: certificate to bind; null / 0 = automatic (an unbound library certificate covering the name is attached)  

**`GET /api/v1/waf/sites/cert-candidates`** — Certificates that can serve `hostname` (v9.0, for the site editor's Certificate field): every issued certificate covering the name (wildcards included) with expiry, issuer, domains, the site it is bound to and `action` — keep (this site's), attach (unbound), share (live for another site and covers both names), move (bound to a site that does not serve with it) or refused (expired, no key, or the live certificate of another TLS site) with a `note`. `automatic` is the certificate the gateways would use when none is chosen (for a new site: the unbound one attached on save, else a shared library certificate), `automatic_note` says it in words. Raises 400 on an invalid hostname and 404 for an unknown site_id.  
Access: signed-in user.  
Parameters: `hostname` (query, string, required); `site_id` (query, integer) — the site being edited (omit when creating)  

**`GET /api/v1/waf/sites/deployment`** — Deployment truth for every protected site (v9.0): per site the summary (status live | partial | not_live | degraded | no_gateways, label such as "Live 2/2", served and total gateways, reason, not_live_since) and per registered gateway its state (live_https, live_http, pending, stalled, offline_missing, offline_serving, not_served, not_assigned, unknown) with reason, since, fix and whether the node runs the latest bundle. What a gateway runs comes from its reported `serving` list, or — for agents that do not report it — the manifest of the bundle it applied. `banner` lists gateways that are offline or stalled with the sites not live there and the fix. `since` adds `deploy` progress per site (has every online gateway applied a bundle fetched after that time?). Records each site's status for WAF-SITE-NOT-LIVE.  
Access: signed-in user.  
Parameters: `since` (query, string) — ISO time of a save: adds deploy progress  

**`GET /api/v1/waf/sites/gateways`** — For every protected site: the gateway groups it is attached to (name, mode, front door, nodes with state and whether the node's running configuration contains the site, and the group's DNS failover - active, or the reason it is not, the provider and TTL), the nodes that are in no group (they serve every site), `node_count`, `live_count` and `dns_failover` (true when a group of the site fails over through DNS). Also every group, for the attach dialog. Any signed-in user with access to the WAF.  
Access: signed-in user.  

**`DELETE /api/v1/waf/sites/{site_id}`** — Stop protecting a site: removes its policy, routing and redirect rules; gateways drop it on their next sync. Its certificates are kept, unbound, and its proxy record stays as a DNS-only record. Attack history is kept when keep_events=true. Re-creating a site with the same hostname (v9.0) switches that record back to Proxied and re-attaches an unbound certificate that covers it.  
Access: admin or analyst.  
Parameters: `site_id` (path, integer); `keep_events` (query, boolean, default False)  

**`PATCH /api/v1/waf/sites/{site_id}`** — Edits a protected site; only fields present in the body change, all are validated before anything is written. name, owner, notes, mode, tls, static-asset `cache` ({enabled, ttl_s 30 s … 30 d, extensions [] = default list}) as before, and (v9.0): `hostname` — validated like create, lower-cased; renames the site's proxy record and the default pool's SNI when it was the old name; policy, routing, events and certificates stay; an active certificate that does not cover the new name is set inactive and an unbound one that does is attached (warnings say so). `upstream` — while the default pool still mirrors the upstream, the pool (and the proxy record's origin) follow; once Routing owns the origin the change is refused with 409. `certificate_id` — bind and activate that certificate (moved from a site that does not serve with it; a certificate that is live for another TLS site is refused with 409 unless it also covers that site's name, then it is shared); 0 = automatic. Returns the site with `changed` ({field: [before, after]}), `messages`, `warnings`, `deployment` and `deploy_since`. Admin only; audited as waf.site.update with before/after. Raises 404 (site / certificate), 400 (invalid value) and 409 (duplicate hostname or proxy record, Routing owns the origin, certificate refused).  
Access: admin or analyst.  
Parameters: `site_id` (path, integer); body: `name?`: string; `hostname?`: string — v9.0: rename the site (and its proxy record); `upstream?`: string; `mode?`: string; `tls?`: boolean; `owner?`: string; `notes?`: string; `cache?`: CacheIn; `certificate_id?`: integer — v9.0: bind + activate this certificate; 0 = automatic  

**`POST /api/v1/waf/sites/{site_id}/cache/purge`** — Purges the site's static-asset cache on every gateway: bumps the site's cache generation, which is part of the nginx cache key, so the next configuration sync (~10 s) makes every gateway ignore its old entries at once (nginx removes them once inactive). Works whether the cache is on or off. Admin or analyst. Raises 404 when the site is unknown.  
Access: admin or analyst.  
Parameters: `site_id` (path, integer)  

**`GET /api/v1/waf/sites/{site_id}/deployment`** — Deployment truth for one site (v9.0): the summary and one entry per registered gateway (state, reason, since, fix, HTTPS, certificate, online, current) as in /waf/sites/deployment; with `since` (the `deploy_since` a save returned) also `deploy` = {done, ok, live_on, total, message, waiting} — the console polls it after saving a site, an edit or a policy change. Raises 404 when the site is unknown.  
Access: signed-in user.  
Parameters: `site_id` (path, integer); `since` (query, string) — ISO time of a save  

**`PUT /api/v1/waf/sites/{site_id}/gateways`** — Attaches the site to exactly these gateway groups. A group that served every site and is not in the list is changed to serve every other site (its list becomes explicit). Gateways pick the change up with their next sync (about 10 s). When the result leaves the site on no gateway at all (no group and no ungrouped node) `acknowledged: true` is required (400 without it). Audited as waf.site.gateways. Admin only. Raises 404 for an unknown site, 400 for an unknown group.  
Access: admin or analyst.  
Parameters: `site_id` (path, integer); body: `group_ids`: integer[] — the gateway groups that serve this site; every other group stops serving it; `acknowledged?`: boolean — needed when the change leaves the site on no gateway  

**`PUT /api/v1/waf/sites/{site_id}/policy`** — Apply every pending edit of the policy editor at once: validated first, then written in one transaction, so a site never runs half an edit (site fields including the v8.9 `cache` setting, rule changes, new / deleted custom rules). Site fields go through the same validation as PATCH /waf/sites/{id} (v9.0: an upstream change follows the default pool, or 409 when Routing owns the origin). Gateways pick the new configuration up on their next sync (~10 s); the response carries `deploy_since` for GET /waf/sites/{id}/deployment?since= and the site `messages` / `warnings`. Admin or analyst; audited as waf.policy.apply with the site fields before/after.  
Access: admin or analyst.  
Parameters: `site_id` (path, integer); body: `site?`: SitePatch; `rules?`: RuleChange[]; `add_custom?`: CustomRuleNew[]; `delete_rules?`: integer[]  

**`POST /api/v1/waf/sites/{site_id}/pools`** — Creates a backend pool on a site from a name and at least one server (or a shared backend_group_id), validating servers (IP or domain, http/https, port, weight, backup, down, max_fails/fail_timeout_s), load-balancing method (round_robin | least_conn | ip_hash | sticky_cookie | random), Host header, SNI, active health check and health path. Raises 404 for an unknown site or backend group, 400 on missing or invalid values and 409 on a duplicate name.  
Access: admin or analyst.  
Parameters: `site_id` (path, integer); body: `name?`: string; `servers?`: any[]; `lb_method?`: string; `health?`: object; `backend_group_id?`: integer — v8.9: use a shared backend group's origins/method/health; 0 = none; `host_header?`: string; `host_header_value?`: string; `verify_origin_cert?`: boolean; `sni_name?`: string; `health_path?`: string; `max_fails?`: integer; `fail_timeout_s?`: integer; `connect_timeout_s?`: integer; `read_timeout_s?`: integer  

**`POST /api/v1/waf/sites/{site_id}/routes`** — Creates a route on a site, validating its match and options against the site's pools; position defaults to last. Raises 404 for an unknown site and 400 when name or action is missing or the route is invalid.  
Access: admin or analyst.  
Parameters: `site_id` (path, integer); body: `name?`: string; `enabled?`: boolean; `position?`: integer; `match?`: object; `action?`: string; `pool_id?`: integer; `options?`: object  

**`POST /api/v1/waf/sites/{site_id}/routes/reorder`** — Sets the evaluation order of a site's routes from the given id list (positions 10, 20, ...). Raises 400 unless every route id of the site is sent exactly once.  
Access: admin or analyst.  
Parameters: `site_id` (path, integer); body: `ids`: integer[]  

**`GET /api/v1/waf/sites/{site_id}/routing`** — Returns a site's traffic routing: its pools, ordered routes and the id of the default pool, which is created from the site's upstream when missing. Raises 404 when the site is unknown.  
Access: signed-in user.  
Parameters: `site_id` (path, integer)  

**`POST /api/v1/waf/sites/{site_id}/routing/test`** — Evaluates a sample request (method, url, headers, client_ip) against a site's routes and reports the matching route, action and pool, or the default pool when nothing matches. Raises 404 when the site is unknown.  
Access: signed-in user.  
Parameters: `site_id` (path, integer); body: `method?`: string; `url?`: string; `headers?`: object; `client_ip?`: string  

**`GET /api/v1/waf/sites/{site_id}/rules`** — Returns a site's policy: its rules ordered by position and grouped into managed, traffic (rate_limit, geo_block, ip_acl) and custom buckets, together with the site record. Raises 404 when the site is unknown.  
Access: signed-in user.  
Parameters: `site_id` (path, integer)  

**`POST /api/v1/waf/sites/{site_id}/rules`** — Adds a rule to a site after validating and normalising its config. Raises 404 for an unknown site, 400 for an unknown kind, action or bad config, and 409 when a rule with the same name already exists on the site.  
Access: signed-in user.  
Parameters: `site_id` (path, integer); body: `kind`: string; `name`: string; `action?`: string; `enabled?`: boolean; `config?`: object  

**`GET /api/v1/waf/traffic`** — All-traffic dashboard for the WAF from the per-minute rollups the gateways ship (every request, not only attacks): KPIs for the window (requests, blocked, monitored, rate-limited, good bots, automation, humans, 2xx–5xx, bytes in/out, latency avg/p50/p95/p99 and upstream time) with the previous window of equal length for trends, a time series (bucket chosen from the range: 1 min up to 3 h, 5 min ≤ 12 h, 15 min ≤ 2 d, 1 h ≤ 8 d, else 4 h; empty buckets are zero), top paths / countries / status codes / sites, and live connection counts per gateway. Range: minutes (live), hours, or since/until ISO 8601 (default last 24 h). Optional site and gateway filter. Raises 400 for an invalid range.  
Access: signed-in user.  
Parameters: `site_id` (query, integer); `gateway_id` (query, integer); `minutes` (query, integer) — live mode: the last N minutes; `hours` (query, number); `since` (query, string); `until` (query, string)  

**`POST /api/v1/waf/unblock`** — Releases one or more values blocked via /waf/block on one site or every site: IPs leave ACL deny lists (and the global blocklist when no site_id is given), countries leave geo-block lists, path rules are deleted and blocking categories drop to alert. An IP released from the global blocklist is also removed at the antivirus connectors (v9.1). Writes an audit entry. Raises 400 on no values, bad IPs or an unknown target.  
Access: admin or analyst.  
Parameters: body: `target`: string — ip | country | path | kind; `value?`: string; `values?`: string[] — several IPs / CIDRs / countries / paths at once; `site_id?`: integer; `reason?`: string; `direction?`: string — inbound | outbound | both (default both); `scope?`: string — all | groups | agents | none (default all); `scope_groups?`: string[]; `scope_agents?`: string[]  

**`POST /api/v1/waf/url-check`** — Run WAF-style detection on one URL / request line and keep the result.  
Access: signed-in user.  
Parameters: body: `url`: string  

**`DELETE /api/v1/waf/url-checks`** — Deletes the entire URL-check history and returns the number of entries removed.  
Access: signed-in user.  

**`GET /api/v1/waf/url-checks`** — Lists the most recent URL-check results (verdict, score, categories, matched site and simulated action), newest first; limit (default 15, max 100) caps the count.  
Access: signed-in user.  
Parameters: `limit` (query, integer, default 15)  

**`DELETE /api/v1/waf/url-checks/{check_id}`** — Removes one entry from the URL-check history. Succeeds even when no entry with that id exists.  
Access: signed-in user.  
Parameters: `check_id` (path, integer)  

### WAF proxy & redirects

**`GET /api/v1/waf/hosts`** — Lists proxy records ordered by name. Each record carries its values, origins and a `state` explaining what the gateways do with it (served by which gateway, origin, whether public DNS points at the gateway, HTTPS certificate) and what is left to do; v9.0: `state.deployment` is the site's deployment summary and, when the gateways are online but do not really serve the name, state.code is not_live with the reason and the fix first in `actions`. Also returns the gateway addresses, public gateway IPs, gateways and every tag. q (substring), proxied, record_type and tag narrow the list. Creates a missing proxied record for any protected site that has none (sites from before v8.7).  
Access: signed-in user.  
Parameters: `q` (query, string); `proxied` (query, boolean); `record_type` (query, string); `tag` (query, string)  

**`POST /api/v1/waf/hosts`** — Adds a proxy record: A (IPv4), AAAA (IPv6) or CNAME origin, or several values at once. The name may be the zone apex (example.com) or a wildcard (*.example.com). When the name already exists the new values are added to it (several A/AAAA = several origins the gateway balances between). A proxied record creates or links the protected site with the baseline policy and its origin pool. Writes an audit entry and runs a DNS check. Raises 400 on an invalid name, value, scheme, ttl or certificate, or when the content is a gateway address, and 409 when a CNAME would be mixed with other values.  
Access: admin or analyst.  
Parameters: body: `name`: string; `record_type?`: string; `content?`: string; `values?`: ValueIn[] — several values for the name; replaces record_type/content; `origin_port?`: integer; `origin_scheme?`: string; `proxied?`: boolean; `ttl?`: string; `tags?`: string[]; `comment?`: string; `cert_id?`: integer — pin a certificate for HTTPS (0 or null = automatic)  

**`POST /api/v1/waf/hosts/dns-check`** — Resolves every proxy record (a wildcard through one label below it), compares the answers with the gateway addresses and origins, stores each record's dns_status (ok, partial, bypass, elsewhere, unresolved, dns_only, no_gateway) and answer, and returns the summary counts with the updated records.  
Access: signed-in user.  

**`GET /api/v1/waf/hosts/export`** — Exports every proxy record as CSV (default; one row per value) or, with fmt=bind, a BIND zone file of the ORIGIN values (proxied hostnames must point at the gateway in public DNS, not at these).  
Access: signed-in user.  
Parameters: `fmt` (query, string, default csv)  

**`POST /api/v1/waf/hosts/import`** — Parses a BIND zone file (as exported by registrars and Cloudflare, including cf-proxied tags, $ORIGIN/$TTL, '@', relative and wildcard names, multi-line SOA) or the CSV export into proxy records; several values for one name are merged. zone supplies the domain for '@' when the file has no $ORIGIN. Values that are gateway addresses are ignored (they are not origins). Without apply it returns a preview (add/update/keep/skip per name and parse problems); with apply=true it writes the records, links proxied ones to protected sites, writes an audit entry and runs a DNS check.  
Access: admin or analyst.  
Parameters: body: `text`: string; `apply?`: boolean; `proxied_default?`: boolean; `zone?`: string — zone for '@' and relative names when the file has no $ORIGIN  

**`DELETE /api/v1/waf/hosts/{hid}`** — Removes a proxy record and the protected site linked to it (policy, routing and its redirect rules; certificates stay in the library and attack history is kept), so the gateways stop serving the name on their next sync. Writes an audit entry. Raises 404 when the record is unknown.  
Access: admin or analyst.  
Parameters: `hid` (path, integer)  

**`PATCH /api/v1/waf/hosts/{hid}`** — Edits a proxy record. values replaces all of the name's values (or record_type/content the first one). Turning proxied on creates or links the protected site; while proxied, the site's hostname, origin pool and SNI follow the record (renaming the record renames the site). Turning it off (DNS only) stops the gateways serving it and keeps its policy. cert_id pins a certificate (0 = automatic). Writes an audit entry and re-runs the DNS check. Raises 404 for an unknown record, 400 on invalid values and 409 on a duplicate name.  
Access: admin or analyst.  
Parameters: `hid` (path, integer); body: `name?`: string; `record_type?`: string; `content?`: string; `values?`: ValueIn[]; `origin_port?`: integer — 0 = default for the scheme; `origin_scheme?`: string; `proxied?`: boolean; `ttl?`: string; `tags?`: string[]; `comment?`: string; `cert_id?`: integer — 0 = automatic  

**`GET /api/v1/waf/hosts/{hid}/certificates`** — Certificates that cover the record's name and can be pinned on it, with the one the gateway currently uses (pinned, the site's own, or the best match from the library). Raises 404 when the record is unknown.  
Access: signed-in user.  
Parameters: `hid` (path, integer)  

**`GET /api/v1/waf/redirects`** — Lists redirect rules in evaluation order with the hostname each applies to and site_served (false when that host is DNS only or its site was deleted, so the gateways never apply the rule); site_id narrows the list to that site's rules plus the global ones.  
Access: signed-in user.  
Parameters: `site_id` (query, integer)  

**`POST /api/v1/waf/redirects`** — Creates a redirect rule after validating it, appended last in evaluation order and saved as a draft unless deploy=true. Writes an audit entry. Raises 400 on an invalid rule and 404 when site_id is unknown.  
Access: admin or analyst.  
Parameters: body: `name`: string; `site_id?`: integer; `match_type?`: string; `request_url?`: string; `conditions?`: object[]; `joiner?`: string; `target_url`: string; `status_code?`: integer; `preserve_query?`: boolean; `enabled?`: boolean; `deploy?`: boolean  

**`POST /api/v1/waf/redirects/reorder`** — Sets the evaluation order of redirect rules from the given id list (positions 10, 20, ...); ids not found are ignored. Returns every rule in its new order.  
Access: admin or analyst.  
Parameters: body: `ids`: integer[]  

**`GET /api/v1/waf/redirects/templates`** — Returns three ready-made redirect rule templates (HTTP to HTTPS, WWW to root, move to another domain) filled in with the first protected site's hostname.  
Access: signed-in user.  

**`POST /api/v1/waf/redirects/test`** — Evaluates the deployed, enabled redirect rules (plus drafts when include_drafts=true and an unsaved draft rule when given) against a sample request and reports which rule fires and the resulting status and location. Raises 400 on an invalid URL or rule.  
Access: signed-in user.  
Parameters: body: `url`: string; `method?`: string; `ip?`: string; `country?`: string; `user_agent?`: string; `include_drafts?`: boolean; `draft?`: object  

**`DELETE /api/v1/waf/redirects/{rid}`** — Deletes a redirect rule and writes an audit entry. Raises 404 when the rule is unknown.  
Access: admin or analyst.  
Parameters: `rid` (path, integer)  

**`PATCH /api/v1/waf/redirects/{rid}`** — Updates a redirect rule's fields, re-validating the merged rule, and can change its enabled flag or site. Writes an audit entry. Raises 404 when the rule is unknown and 400 when the result is invalid.  
Access: admin or analyst.  
Parameters: `rid` (path, integer); body: `name?`: string; `site_id?`: integer; `match_type?`: string; `request_url?`: string; `conditions?`: object[]; `joiner?`: string; `target_url?`: string; `status_code?`: integer; `preserve_query?`: boolean; `enabled?`: boolean  

**`POST /api/v1/waf/redirects/{rid}/deploy`** — Puts a draft redirect rule live so gateways apply it on their next sync; the rule is validated first. Writes an audit entry. Raises 404 for an unknown rule and 400 for an invalid one.  
Access: admin or analyst.  
Parameters: `rid` (path, integer)  

**`POST /api/v1/waf/redirects/{rid}/undeploy`** — Returns a deployed redirect rule to draft so gateways drop it on their next sync. Writes an audit entry. Raises 404 when the rule is unknown.  
Access: admin or analyst.  
Parameters: `rid` (path, integer)  

### WAF DNS providers

**`GET /api/v1/waf/dns/changes`** — History of "point to gateway" applies (newest first, max 100) with before / after values per record and their revert state. Admin only.  
Access: admin or analyst.  
Parameters: `provider_id` (query, integer)  

**`POST /api/v1/waf/dns/changes/{cid}/revert`** — Puts back the values an apply replaced (only the changes that succeeded). Raises 409 when someone changed those records at the provider since (unless force=true) or when it was already reverted, 404 when unknown. Admin only.  
Access: admin or analyst.  
Parameters: `cid` (path, integer); body: `force?`: boolean  

**`GET /api/v1/waf/dns/kinds`** — Supported DNS providers: the credential fields each needs, options, minimum TTL, documentation link and the provider's API access rules (e.g. GoDaddy's account eligibility), plus a note that live calls are untested.  
Access: signed-in user.  

**`GET /api/v1/waf/dns/providers`** — Lists DNS provider connections with a credential hint (never the credentials), cached zones and the last connection test. Admin only.  
Access: admin or analyst.  

**`POST /api/v1/waf/dns/providers`** — Adds a DNS provider connection; credentials are encrypted with CRED_ENC_KEY. Admin only. Raises 400 for an unknown kind or missing credential and 409 when the name exists.  
Access: admin or analyst.  
Parameters: body: `name`: string; `kind`: string; `credentials?`: object; `options?`: object  

**`DELETE /api/v1/waf/dns/providers/{pid}`** — Deletes a connection and its stored credentials (records at the provider are not touched; the change history is kept). Admin only. Raises 404 when unknown.  
Access: admin or analyst.  
Parameters: `pid` (path, integer)  

**`PATCH /api/v1/waf/dns/providers/{pid}`** — Renames a connection, replaces credentials (fields left empty keep their stored value) or changes options. Admin only. Raises 404 when unknown.  
Access: admin or analyst.  
Parameters: `pid` (path, integer); body: `name?`: string; `credentials?`: object; `options?`: object  

**`POST /api/v1/waf/dns/providers/{pid}/test`** — Calls the provider's API with the stored credentials (Cloudflare: token verify; all: list zones), stores the result and the zone list. Admin only. Returns ok=false with the provider's error text when the call fails.  
Access: admin or analyst.  
Parameters: `pid` (path, integer)  

**`GET /api/v1/waf/dns/providers/{pid}/zones`** — Zones (domains) in the provider account, from the last test or re-read with refresh=true; each with how many Proxy-tab records fall inside it. For the manual provider the zones are derived from the Proxy tab's records. Admin only.  
Access: admin or analyst.  
Parameters: `pid` (path, integer); `refresh` (query, boolean, default False)  

**`POST /api/v1/waf/dns/providers/{pid}/zones/{zone}/apply`** — Applies exactly the previewed "point to gateway" diff at the provider. The plan is recomputed and must match plan_hash (409 when the provider or the records changed since the preview). The previous values are stored so the change can be reverted; stops at the first failing call (status partial or failed). Admin only. Raises 400 for the manual provider.  
Access: admin or analyst.  
Parameters: `pid` (path, integer); `zone` (path, string); body: `names?`: string[]; `ttl?`: integer; `plan_hash`: string  

**`POST /api/v1/waf/dns/providers/{pid}/zones/{zone}/import`** — Reads the zone's A/AAAA/CNAME records from the provider into the Proxy tab (same rules as the zone-file import: values that are gateway addresses are not taken as origins; names already present are updated). Without apply it returns the preview; names limits the import to those hostnames. Admin only.  
Access: admin or analyst.  
Parameters: `pid` (path, integer); `zone` (path, string); body: `apply?`: boolean; `proxied_default?`: boolean; `names?`: string[]  

**`POST /api/v1/waf/dns/providers/{pid}/zones/{zone}/plan`** — Preview of "point to gateway": for each proxied record in the zone (or only `names`), the A records become the gateways' public IPv4 addresses, AAAA their IPv6 addresses (or are removed when the gateways have none) and a CNAME at the name is removed. Returns the diff (before/after per name and type), warnings, the TTL used (clamped to the provider's minimum) and plan_hash to pass to apply. Nothing is changed. For the manual provider "before" is today's public DNS answer and the diff is the list of records to change by hand. Admin only.  
Access: admin or analyst.  
Parameters: `pid` (path, integer); `zone` (path, string); body: `names?`: string[]; `ttl?`: integer  

**`GET /api/v1/waf/dns/providers/{pid}/zones/{zone}/records`** — The zone's A, AAAA and CNAME records at the provider, grouped by name, each marked with whether it is in the Proxy tab, proxied, and already pointing at a gateway. Admin only. Raises 400 for the manual provider (no API).  
Access: admin or analyst.  
Parameters: `pid` (path, integer); `zone` (path, string)  

### WAF analytics

**`GET /api/v1/waf/analytics/cache`** — Cache dashboard (the gateways' static-asset cache, per-site setting): cache hit rate (cached / (cached + proxied to origin)), cached and uncached requests, bandwidth from cache, total data transfer, bandwidth saved, requests by cache status over time (Hit / Miss / Expired / Revalidated / Bypass / Stale / Dynamic / None), cached vs uncached requests and bytes over time, top cached / uncached paths and content types, cache statuses — plus the cache setting of the selected site and of every site. Same filters as /waf/analytics/requests. Raises 400 for an invalid range or filter.  
Access: signed-in user.  
Parameters: `site_id` (query, integer); `gateway_id` (query, integer); `minutes` (query, integer); `hours` (query, number); `since` (query, string); `until` (query, string); `compare` (query, boolean, default True); `filter` (query, string); `value` (query, string)  

**`GET /api/v1/waf/analytics/detail`** — v9.6.1 click-through for one value of an analytics dimension — what the console shows when an IP, country, path, ASN, referrer, browser … is clicked on a dashboard list. Returns the value's own request series over the window (one point per bucket), its total and share of all requests, the previous period's total, first and last minute seen, the busiest bucket, the split per protected site and per gateway, and — for dimensions that are also recorded on WAF events (ip, country, path, city, host) — the attacks carrying that value: totals, blocked count, categories, the other side (paths for an IP, IPs for a path) and the last event; for an IP also whether it is on the RADIS blocklist. Dimensions: the dashboard filter dimensions plus user_agent, mitigated_*, cached_path, uncached_path, origin_path, product, action, slowest_path, path_bytes. Range and site / gateway filters as the dashboards. Raises 400 for an unknown dimension.  
Access: signed-in user.  
Parameters: `dim` (query, string, required); `key` (query, string, required); `site_id` (query, integer); `gateway_id` (query, integer); `minutes` (query, integer); `hours` (query, number); `since` (query, string); `until` (query, string)  

**`GET /api/v1/waf/analytics/dns`** — DNS dashboard. RADIS is not an authoritative DNS server, so there are no query counts by record type the way a DNS provider shows them; this returns what the WAF does know: the proxy records (name, type, TTL, proxied, current DNS check status and answer), the DNS check history over time by status (from waf_dns_checks, written by every check), failing names (latest check not ok), records by type / TTL / proxied, the IP versions in the answers, query names actually seen in the Host header of requests through the gateways (from the rollups), and the DNS provider sync history (waf_dns_changes). Range as the other dashboards (default 24 h); site_id limits the Host names to that site. Raises 400 for an invalid range.  
Access: signed-in user.  
Parameters: `site_id` (query, integer); `gateway_id` (query, integer); `minutes` (query, integer); `hours` (query, number); `since` (query, string); `until` (query, string); `compare` (query, boolean, default True)  

**`GET /api/v1/waf/analytics/metric`** — v9.6.1 click-through for one KPI tile (requests, rps, bytes_out, visits, pageviews, s5xx, s4xx, blocked, rate_limited, bots, served_cache, origin_failed; the console's tile ids mitigated / total / bytes / 5xx / 4xx / hitrate / ratelimit are accepted as aliases). Returns the metric's series for the window and for the previous period of the same length (aligned point by point, so the chart shows both), the totals and change, the busiest bucket, an hour-of-day profile, the split per protected site and per gateway, and the top lists that explain the metric (e.g. mitigated paths / IPs / countries for blocked, paths by bytes for data transfer). Range and site / gateway filters as the dashboards. Raises 400 for an unknown metric.  
Access: signed-in user.  
Parameters: `metric` (query, string, required); `site_id` (query, integer); `gateway_id` (query, integer); `minutes` (query, integer); `hours` (query, number); `since` (query, string); `until` (query, string)  

**`GET /api/v1/waf/analytics/origin`** — Origin dashboard: origin reachability and connection success (requests that got a TCP/TLS connection to an origin ÷ requests sent to an origin), origin response p50 / p95 / p99, origin error rate (5xx answered by the origin ÷ requests to origin), requests to origin, data received from origins; over time: connection outcomes (reached / failed), the connection breakdown (average connect = TCP + TLS handshake, wait for the first header byte, body transfer), origin response percentiles, requests to origin, origin status codes by class; top paths by origin requests, origin status codes, origin IPs and the per-endpoint table (requests, origin requests, average / max origin response, 4xx and 5xx rate, connection failures, bytes). Same filters as /waf/analytics/requests. Raises 400 for an invalid range or filter.  
Access: signed-in user.  
Parameters: `site_id` (query, integer); `gateway_id` (query, integer); `minutes` (query, integer); `hours` (query, number); `since` (query, string); `until` (query, string); `compare` (query, boolean, default True); `filter` (query, string); `value` (query, string)  

**`GET /api/v1/waf/analytics/performance`** — Performance dashboard: edge TTFB p50 / p95 / p99 (nginx $request_time) and origin response p50 / p95 / p99 ($upstream_response_time) as KPIs and over time, requests by HTTP protocol over time, TLS versions, slowest paths (average and maximum origin response per path from the per-path table — the gateway keeps sums, not a per-path histogram, so this is not a p95) and top paths by data transfer. Same filters as /waf/analytics/requests. Raises 400 for an invalid range or filter.  
Access: signed-in user.  
Parameters: `site_id` (query, integer); `gateway_id` (query, integer); `minutes` (query, integer); `hours` (query, number); `since` (query, string); `until` (query, string); `compare` (query, boolean, default True); `filter` (query, string); `value` (query, string)  

**`GET /api/v1/waf/analytics/requests`** — Requests dashboard: KPIs for the window (requests, data transfer, visits, cache hit rate, 5xx rate, edge TTFB p95 …) with the previous period for change arrows (compare=true), a time series per bucket (requests, bytes, status classes, cache statuses, TTFB / origin percentiles from the gateway histograms), and top lists: paths, countries, client IPs, ASNs, referrers, hosts, browsers, operating systems, device types, HTTP versions, user agents, status codes, cache statuses, content types, data centres (gateways). Range: minutes (live), hours or since/until (default 24 h). Optional site / gateway filter and one dimension filter (filter + value). Raises 400 for an invalid range or filter.  
Access: signed-in user.  
Parameters: `site_id` (query, integer); `gateway_id` (query, integer); `minutes` (query, integer); `hours` (query, number); `since` (query, string); `until` (query, string); `compare` (query, boolean, default True); `filter` (query, string); `value` (query, string)  

**`GET /api/v1/waf/analytics/security`** — Security dashboard: total and mitigated requests (blocked or rate-limited by the gateway), mitigation rate, requests touched by custom rules / rate limiting / managed (OWASP CRS) rules — each as a KPI with the previous period — request outcomes over time (mitigated by the WAF, served by the WAF without an origin: redirects, static answers, cache hits; served by the origin), mitigations by action over time (block / log), requests by security product over time, top security products, security actions, top mitigated paths / countries / client IPs. Same filters as /waf/analytics/requests. Raises 400 for an invalid range or filter.  
Access: signed-in user.  
Parameters: `site_id` (query, integer); `gateway_id` (query, integer); `minutes` (query, integer); `hours` (query, number); `since` (query, string); `until` (query, string); `compare` (query, boolean, default True); `filter` (query, string); `value` (query, string)  

**`GET /api/v1/waf/analytics/visitors`** — Visitors dashboard: pageviews (2xx HTML answers to human user agents) and visits (a client IP + user agent with no request in the previous 30 minutes) over time, geography (all countries for the map + top countries), content (top paths, hosts), technology (device types over time, operating systems, browsers, user agents) and traffic & network (referrers, ASNs, data centres = gateways). Same filters as /waf/analytics/requests. Raises 400 for an invalid range or filter.  
Access: signed-in user.  
Parameters: `site_id` (query, integer); `gateway_id` (query, integer); `minutes` (query, integer); `hours` (query, number); `since` (query, string); `until` (query, string); `compare` (query, boolean, default True); `filter` (query, string); `value` (query, string)  

### WAF admin

**`POST /api/v1/waf/admin/enable-ha`** — One click “Enable HA” — Manual path (any server): creates the gateway group (active-passive with a keepalived virtual IP, or active-active behind DNS round-robin / an external load balancer), registers the listed nodes (new names get a token, shown once; node_id moves an existing gateway), and returns for every node the exact setup-waf.sh command (URL, token, node name, VIP, VRRP priority — 150 for the first node then 100, 90, … — router id, peers = the other nodes' addresses, firewall) and, for new nodes, a one-line installer with a one-time code valid installer_hours (default 24 h; tracked as a node job under /waf-cloud/jobs). The Automatic path (RADIS creates the VMs in Oracle Cloud) is POST /waf-cloud/enable-ha. Optionally links the API-driven DNS provider used for active-active DNS changes and limits the group to given sites. Admin only. Raises 400 for an invalid virtual IP or a missing one in active-passive mode, 404 for unknown sites / provider / node, 409 for a duplicate group name or a node already in another group.  
Access: admin or analyst.  
Parameters: body: `installer_hours?`: number — validity of each new node's one-line installer code; `name`: string; `description?`: string; `mode?`: string; `virtual_ip?`: string; `ha_router_id?`: integer; `ha_interface?`: string; `all_sites?`: boolean; `site_ids?`: integer[]; `dns_provider_id?`: integer; `trusted_proxies?`: string; `nodes`: NodeSpec[]; `front_door?`: string; `lb_pair?`: object; `dns_failover?`: object; `lb_nodes?`: boolean — lb_pair: also register the primary and backup LB nodes (one-line installers)  

**`POST /api/v1/waf/admin/groups/{gid}/dns/apply`** — Applies exactly the previewed node DNS change at the provider (recomputed; 409 when the records changed since the preview), records it under Proxy → DNS changes (revertable) and writes an audit entry. Admin only. Raises 400 for the manual provider.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `action`: string; `node_id`: integer; `ttl?`: integer; `plan_hash`: string  

**`POST /api/v1/waf/admin/groups/{gid}/dns/plan`** — Preview of adding (action=add) or removing (remove) a node of an active-active group in DNS: for every proxied hostname the group serves, the A/AAAA records at the group's DNS provider become exactly the public addresses of the group's non-draining nodes plus / minus this node's. Returns the diff per record, warnings, the address set, the TTL and plan_hash for apply; nothing is changed. Admin only. Raises 400 when the group is not active-active, has no provider, the node has no public IP or the removal would empty DNS; 404 for unknown ids.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `action`: string; `node_id`: integer; `ttl?`: integer  

**`POST /api/v1/waf/admin/groups/{gid}/join-command`** — Add node — Manual path (any server): with `name` a new gateway is registered in the group (token shown once) and gets the setup-waf.sh command plus a one-line installer (one-time code, installer_hours, tracked as a node job); with `node_id` an existing gateway is moved in (rotate=true issues a new token so the command is complete, otherwise it carries a placeholder). lb_backend + private_ip put the new node behind the group's OCI Network Load Balancer once it is online. Priority defaults to 100 (active- passive), peers to the other nodes' addresses. Admin only. Raises 404 for an unknown group / node, 409 for a node in another group, 400 for lb_backend without a load balancer or a private IP.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `name?`: string; `node_id?`: integer — an existing registered gateway to move into the group; `priority?`: integer; `peers?`: string[]; `interface?`: string; `trusted_proxies?`: string; `rotate?`: boolean — node_id given: issue a new token so the command is complete; `installer_hours?`: number — validity of the one-line installer code (new nodes); `lb_backend?`: boolean — add the node to the group's OCI Network Load Balancer (needs private_ip); `private_ip?`: string — the node's private IP (load balancer backend)  

**`GET /api/v1/waf/admin/groups/{gid}/load`** — Aggregated load history of a group (req/s and connections summed over nodes, CPU / memory averaged, latency p95 and 5xx % over all its traffic) and the scaling evaluation against the group's thresholds. Raises 404 for an unknown group.  
Access: signed-in user.  
Parameters: `gid` (path, integer); `minutes` (query, integer, default 60)  

**`PATCH /api/v1/waf/admin/groups/{gid}/scaling`** — Sets a group's load-based scaling thresholds — requests/s, CPU %, memory %, open connections, latency p95 (ms), 5xx rate (%) — with the sustain window (minutes a threshold must stay exceeded before WAF-SCALE-UP is raised and the banner appears), the API-driven DNS provider for active-active DNS changes (0 = none) and the VRRP router id / interface used in generated node commands. Admin only. Raises 404 for an unknown group / provider and 400 for invalid thresholds.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `scaling?`: object; `dns_provider_id?`: integer — 0 = none; `ha_router_id?`: integer; `ha_interface?`: string  

**`GET /api/v1/waf/admin/nodes`** — The WAF → Admin dashboard: every gateway node with its role (active / standby / standalone / draining / fault), group and virtual IP, latest load (CPU %, memory, open connections, requests/s from the 8.9 agent), live traffic of the last 5 min from the rollups (req/s, latency p95, 5xx rate, bandwidth), configuration version and sync state, update_available, GeoIP state, last error, keepalived state / priority and whether the node accepts HA commands, pending commands and the last result, origin health; plus every group with its status, scaling thresholds and the current evaluation (breached → reasons + ready-made add-node command), the API-driven DNS providers usable for active-active DNS changes, the gateway package version and a hint when nothing is registered.  
Access: signed-in user.  

**`GET /api/v1/waf/admin/nodes/{nid}/commands`** — Pending commands of a node and its latest results (newest first, last 30): {id, cmd, ok, output, result, ts}. Raises 404 for an unknown node.  
Access: signed-in user.  
Parameters: `nid` (path, integer)  

**`POST /api/v1/waf/admin/nodes/{nid}/commands`** — Queues a command the node's agent picks up with its next status report (≤ 10 s) and answers in the one after; poll GET …/commands for the result. Commands: `failover` — the node gives up the virtual IP (VRRP priority lowered to 10; the other node takes over within ~3 s); `ha_priority` {priority | restore} — set the keepalived priority or put back the configured one; `probe_now` — run the origin health probes immediately; `fetch` {path, host, scheme} — the gateway requests the hostname through its own nginx and reports status, latency and the origin that answered. Admin only. Raises 404 for an unknown node, 400 when the agent predates 8.9, when HA commands are not possible on the node (no keepalived / helper) or for failover on a node that does not hold the virtual IP.  
Access: admin or analyst.  
Parameters: `nid` (path, integer); body: `cmd`: string; `priority?`: integer — ha_priority: new VRRP priority; `restore?`: boolean — ha_priority: put back the priority setup-waf.sh configured; `path?`: string — fetch: request path; `host?`: string — fetch: hostname (Host header / SNI); `scheme?`: string  

**`POST /api/v1/waf/admin/nodes/{nid}/drain`** — Takes a node out of its group gracefully (drain=true) or back in: a draining node is left out of DNS plans for its group, its keepalived priority is lowered to 10 so the virtual IP moves to a peer (when the node accepts HA commands), and the console shows it as draining; it keeps syncing and serving whatever still reaches it. drain=false restores the configured priority. Admin only. Raises 404 for an unknown node.  
Access: admin or analyst.  
Parameters: `nid` (path, integer); body: `drain?`: boolean  

**`GET /api/v1/waf/admin/nodes/{nid}/load`** — Load history of one node, one point per minute (CPU %, memory %, open connections, requests/s from the agent; latency p95, 5xx % and bandwidth from the traffic rollups). Raises 404 for an unknown gateway.  
Access: signed-in user.  
Parameters: `nid` (path, integer); `minutes` (query, integer, default 60)  

**`GET /api/v1/waf/admin/scaling`** — Scaling state of every group: thresholds, current values, breached (with the reasons) and the ready-made command for one more node — what the WAF-SCALE-UP detection and the Admin banner are based on.  
Access: signed-in user.  

### WAF node operations

**`GET /api/v1/waf/admin/gateway-updates`** — v9.15.0: what the update button needs: `latest_version` (the gateway package this server offers), every node with its version, `needs_update`, `can_update` and - when it cannot - `why_not` (SSH access not set up, already on the version, a stopped standby ...), its group, `healthy_peers` and `last_healthy`; `job` = the job that runs now or the last one, with each node's state (waiting, running, done, failed, skipped, not_started), message and the end of update-gateway.sh's output. Admin only.  
Access: admin or analyst.  

**`POST /api/v1/waf/admin/gateway-updates`** — v9.15.0: updates the chosen gateway nodes to the server's gateway package, ONE AFTER THE OTHER in the order given. For each node the console starts update-gateway.sh on the host over SSH, waits until it ends and until the node reports the new version, and only then goes on. A node that fails stops the job: the nodes after it are not touched (update-gateway.sh rolls its own node back). Needs acknowledged=true (400 without it): each node restarts for 10 to 30 seconds. A node that is the only healthy one of its group is refused unless allow_last=true. Audited as waf.gateway.update. Admin only. Raises 400 when a chosen node cannot be updated (with the reason), 409 when a job is running.  
Access: admin or analyst.  
Parameters: body: `node_ids`: integer[] — in the order they are to be updated; `acknowledged?`: boolean; `allow_last?`: boolean — also update a node that is the only healthy one of its group  

**`POST /api/v1/waf/admin/gateway-updates/{job_id}/stop`** — v9.15.0: stops a running update job AFTER the node that is being updated now: that node finishes (an update is never cut in the middle), the nodes after it are not started. Admin only. Raises 404 for an unknown job, 400 when it is not running.  
Access: admin or analyst.  
Parameters: `job_id` (path, integer)  

**`DELETE /api/v1/waf/admin/nodes/{nid}/access`** — Removes the stored SSH access of the host (the console can no longer read its containers or restart it over SSH). The key on the host is not touched. Admin only.  
Access: admin or analyst.  
Parameters: `nid` (path, integer)  

**`GET /api/v1/waf/admin/nodes/{nid}/access`** — How the console reaches this gateway's host over SSH (host, port, user, container tool, the stored host key's fingerprint, the last Test), the console's public key, the setup lines for the host, a suggested address when nothing is stored, and the journal units offered. v9.15.1: `keys` = the stored SSH keys (name, fingerprint, whether the private half is stored, whether the key was attached to this node's machine at creation), `creation_key` = the one to use, `suggested_user` = the user that key belongs to on the machine. Admin only. Raises 404 for an unknown node.  
Access: admin or analyst.  
Parameters: `nid` (path, integer)  

**`PUT /api/v1/waf/admin/nodes/{nid}/access`** — Stores how the console reaches the host. `ssh_key_id` (v9.15.1) signs in with a stored SSH key whose private half is stored - the key attached when the machine was created; without it the console's own key is used. Root is refused with the console's own key. Changing the host or the port forgets the stored host key, so Test must be pressed again. Creates the console's key when there is none yet. Admin only. Raises 400 for an invalid host, user or container name, 404 for an unknown node.  
Access: admin or analyst.  
Parameters: `nid` (path, integer); body: `host`: string; `port?`: integer; `username?`: string; `use_sudo?`: boolean; `container?`: string; `ssh_key_id?`: integer — v9.15.1: sign in with this stored SSH key (its private half must be stored); absent = the console's own key  

**`POST /api/v1/waf/admin/nodes/{nid}/access/creation-key`** — v9.15.1: sets SSH access to this node's host up in one step with the key that was attached when its machine was created (or `ssh_key_id`): host = the machine's address, user = the image's user (or `username`), then the same Test as the button - the host key is stored at this first contact. No line has to be run on the host. Returns the Test result and the access. Admin only, audited. Raises 400 when no stored key with its private half fits, or no address of the node is known; 404.  
Access: admin or analyst.  
Parameters: `nid` (path, integer); body: `username?`: string — default: the user of the machine's image; `ssh_key_id?`: integer; `port?`: integer  

**`POST /api/v1/waf/admin/nodes/{nid}/access/forget-host-key`** — Forgets the stored host key, so the next Test stores the key the host presents then. For a host that was reinstalled. Needs acknowledged=true (400 without it): if the host was not reinstalled, a changed key means something else answers at its address. Admin only.  
Access: admin or analyst.  
Parameters: `nid` (path, integer); body: `acknowledged?`: boolean  

**`POST /api/v1/waf/admin/nodes/{nid}/access/test`** — Connects to the host with the console's key. The first successful contact stores the host's key (shown as a fingerprint); later connections refuse a host whose key differs. Also finds whether podman or docker holds the gateway container and whether sudo works without a password. Returns {ok, note, runtime, host_key_fingerprint, host_key_first_seen, container_found}; a failed connection is returned as ok=false with the sentence in `error`, not as an HTTP error. Admin only. Raises 400 when no access is stored.  
Access: admin or analyst.  
Parameters: `nid` (path, integer)  

**`POST /api/v1/waf/admin/nodes/{nid}/remote`** — Runs one read-only action on the gateway host over SSH and returns its output: `ps` (every container: name, image, status), `logs` {container, tail} (the container's output, with timestamps), `inspect` {container} (state, restarts, health, mounts, environment), `journal` {unit, tail} (journalctl of a systemd unit). No other command can be run. Values that look like secrets (TOKEN=, PASSWORD=, ...) are replaced by ***. Every call is in the audit log (who, node, action, container / unit - not the output). A failed connection or command is returned as ok=false with the sentence in `error`. Admin only. Raises 400 when SSH access is not set up or an argument is invalid.  
Access: admin or analyst.  
Parameters: `nid` (path, integer); body: `action`: string; `container?`: string; `unit?`: string; `tail?`: integer — lines from the end (10 to 2000, default 200)  

**`POST /api/v1/waf/admin/nodes/{nid}/restart`** — Restarts, stops or starts a gateway node (v9.14: `action`, and `hard` for a forced restart or stop). Restart and stop need acknowledged=true (400 without it); start does not. `route` picks sync, cloud or ssh; absent, the plan's choice is used. Written to the audit log as waf.gateway.restart with the route, who asked, the acknowledgement and whether it was the last healthy node of its group, and to WAF > Logs. The answer is the restart record; GET /waf/admin/restarts shows whether the node came back. Admin only. Raises 404 for an unknown node, 400 when the route cannot reach the node or the node is a stopped standby, 409 when the same action was sent to this node less than a minute ago (an earlier, different action that has not ended is marked superseded and does not block), 502 when the cloud or the host refused.  
Access: admin or analyst.  
Parameters: `nid` (path, integer); body: `acknowledged?`: boolean; `action?`: string — v9.14: restart, stop or start; `hard?`: boolean — v9.14: forced - no clean shutdown, requests in progress are cut; `route?`: string — absent = the route the plan chose  

**`GET /api/v1/waf/admin/nodes/{nid}/restart-plan`** — What a restart of this node would do: its state, the three routes (sync = through the gateway's own connection, cloud = restart of its virtual machine, ssh = container restart from the console) each with `available` and the reason when not, the route chosen, whether it is the last healthy node of its group, the sentence to acknowledge, and the commands to run on the host itself. `chosen` is null when no route can reach the node. Nothing is changed. v9.14: `action` = restart | stop | start and `hard` (forced) - each route says whether it can do that (a cloud without a hard restart says so; stop and start are not possible through the gateway's own connection). Admin only. Raises 404 for an unknown node.  
Access: admin or analyst.  
Parameters: `nid` (path, integer); `action` (query, string, default restart); `hard` (query, boolean, default False)  

**`GET /api/v1/waf/admin/restarts`** — The restarts asked for from the console, newest first: route, who, when, the node's state and last error before it (the outage cause), and the outcome - `back` with the seconds it took, `sent` while waiting, `not_back` when the node did not report a new start in time (4 minutes; 15 for a virtual-machine restart), or `failed`. Admin only.  
Access: admin or analyst.  
Parameters: `node_id` (query, integer); `limit` (query, integer, default 20)  

**`GET /api/v1/waf/admin/ssh-identity`** — The SSH public key the console signs in to gateway hosts with, its SHA256 fingerprint, and the lines an administrator runs once on a host to let it in (a user limited to the container tool and journalctl). `identity` is null until the key was created. The private key is stored encrypted and is never returned. Admin only.  
Access: admin or analyst.  
Parameters: `username` (query, string, default guardlynx)  

**`POST /api/v1/waf/admin/ssh-identity`** — Creates the console's SSH key pair (ed25519) when there is none. With replace=true a new pair replaces it: only a super admin, and only with acknowledged=true, because every host stops accepting the console until the new public key is put on it (400 without it). Raises 503 when the SSH library is not installed on the server.  
Access: admin or analyst.  
Parameters: body: `replace?`: boolean — make a new key pair; every host then needs the new public key; `acknowledged?`: boolean  

### WAF autoscaling

**`GET /api/v1/waf/autoscale/actions/{aid}`** — One scaling action with its full step log (decision, every OCI call and node-job step it drove, drain progress, the error). Raises 404.  
Access: signed-in user.  
Parameters: `aid` (path, integer)  

**`GET /api/v1/waf/autoscale/groups`** — Every WAF HA group with its scaling policy summary: enabled, mode (off / recommend / automatic) and the mode that really applies (automatic needs an OCI Network Load Balancer; a manual group gets recommendations), paused (+ reason), min / max nodes, the number of nodes, the last evaluation (decision, why it did not act) and the latest action.  
Access: signed-in user.  

**`GET /api/v1/waf/autoscale/groups/{gid}`** — The Scaling tab of one HA group: the saved policy (or the defaults with saved=false), the metric definitions, the group's nodes with their origin (manual / auto-created by the console / by the autoscaler) and live load, the per-minute metrics of the last `minutes` against the thresholds, the evaluation (which thresholds hold and for how long), the decision RADIS would take now and why it would not act (cooldown, paused, max, in-flight action, OCI not ready…), the scheduled minimum in force, when the next evaluation runs, the OCI readiness (automatic mode needs an ACTIVE Network Load Balancer, an account and a node template), the running action and the add-node command for manual groups. Raises 404.  
Access: signed-in user.  
Parameters: `gid` (path, integer); `minutes` (query, integer, default 60)  

**`GET /api/v1/waf/autoscale/groups/{gid}/actions`** — History of the group's scaling actions and recommendations, newest first, with their step status and last message; filter by kind / state; paged (total included). Raises 404.  
Access: signed-in user.  
Parameters: `gid` (path, integer); `kind` (query, string); `state` (query, string); `limit` (query, integer, default 25); `offset` (query, integer, default 0)  

**`POST /api/v1/waf/autoscale/groups/{gid}/pause`** — Pauses (paused=true) or resumes automatic scaling of the group. A running action is not interrupted; while paused nothing new starts automatically (recommendations continue, the console buttons still work). Resume also clears a pause set by a failed action. Admin only, audited. Raises 404, 409 when the group has no saved policy.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `paused`: boolean; `reason?`: string  

**`PUT /api/v1/waf/autoscale/groups/{gid}/policy`** — Saves the group's scaling policy after validation (400 with the field and the reason: min <= max, scale-in threshold below scale-out, windows 1-60 min, step +1/+2 and -1, cooldowns, schedules with days / HH:MM / minimum <= max, IANA time zone, max node changes per hour, drain timeout 30-3600 s; an enabled recommend / automatic policy needs a scale-out threshold or a schedule; account_id must exist; v9.5 warm_pool 0-10 stopped standby nodes). Pausing is separate (POST …/pause). Admin only, audited with the changed fields. Raises 403 / 404 / 400.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `enabled?`: boolean; `mode?`: string — off | recommend | automatic; `min_nodes?`: integer; `max_nodes?`: integer; `metrics?`: object — {"cpu_pct": {"out": 75, "in": 30}, ...} (null = off); `out_window_min?`: integer; `in_window_min?`: integer; `step_out?`: integer; `step_in?`: integer; `cooldown_out_min?`: integer; `cooldown_in_min?`: integer; `schedules?`: any[] — [{"days": [0,1,2,3,4], "start": "09:00", "end": "19:00", "min_nodes": 3}]; `timezone?`: string; `max_changes_per_hour?`: integer; `protect_manual?`: boolean; `scale_in_scope?`: string; `scale_in_pick?`: string; `drain_timeout_s?`: integer; `drain_connections?`: integer; `account_id?`: integer; `warm_pool?`: integer — v9.5: stopped standby nodes kept ready (0-10, Oracle Cloud groups)  

**`POST /api/v1/waf/autoscale/groups/{gid}/scale-in`** — Scale in now: drains one RADIS-created Oracle Cloud node (the chosen one, else the policy's pick) in the Network Load Balancer, waits for its connections to close (or the drain timeout), removes its backends, terminates the VM with its boot volume and unregisters the gateway. Never removes a manual node, never goes below the minimum / scheduled minimum. Requires confirm=true. Admin only, audited. Raises 400 (manual group), 404, 409.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `gateway_id?`: integer — the node to remove (default: the policy's pick); `confirm?`: boolean — must be true (the console asks in the page first)  

**`POST /api/v1/waf/autoscale/groups/{gid}/scale-out`** — Scale out now: starts an action that creates 1-2 Oracle Cloud nodes from the group's template (VM, bootstrap, gateway online, sites deployed, NLB backend) — progress on the action within ~10 s. Ignores cooldowns / pause / metrics but never exceeds max_nodes. Requires confirm=true. Admin only, audited. Raises 400 (manual group — the message carries the install command; OCI not ready), 404, 409 (another action or node job in flight, max).  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `count?`: integer; `confirm?`: boolean — must be true (the console asks in the page first)  

### WAF backends

**`GET /api/v1/waf/backend-groups`** — Named backend groups shared across hostnames: origins with live health (every gateway's probe), balancing method, health-check settings, failover order and which site pools use each group.  
Access: signed-in user.  

**`POST /api/v1/waf/backend-groups`** — Creates a shared backend group from a name and at least one origin (IP or domain, http/https, port, weight, backup, max_fails/fail_timeout_s, down), balancing method (round_robin | least_conn | ip_hash | sticky_cookie | random), Host/SNI/TLS settings and the active health check {enabled, path, interval_s, timeout_s, expected, rise, fall, host}. Admin only. Raises 400 on invalid values (including backups with a hash method) and 409 on a duplicate name.  
Access: admin or analyst.  
Parameters: body: `name?`: string; `description?`: string; `servers?`: any[]; `lb_method?`: string; `host_header?`: string; `host_header_value?`: string; `verify_origin_cert?`: boolean; `sni_name?`: string; `health?`: object; `max_fails?`: integer; `fail_timeout_s?`: integer; `connect_timeout_s?`: integer; `read_timeout_s?`: integer  

**`DELETE /api/v1/waf/backend-groups/{bid}`** — Deletes a shared backend group. Admin only. Raises 404 when unknown and 409 while any hostname's pool still links to it (unlink or point them elsewhere first).  
Access: admin or analyst.  
Parameters: `bid` (path, integer)  

**`PATCH /api/v1/waf/backend-groups/{bid}`** — Edits a shared backend group; every hostname whose pool links to it gets the change on the gateways' next sync. Admin only. Raises 404 when unknown, 400 for invalid values and 409 for a duplicate name.  
Access: admin or analyst.  
Parameters: `bid` (path, integer); body: `name?`: string; `description?`: string; `servers?`: any[]; `lb_method?`: string; `host_header?`: string; `host_header_value?`: string; `verify_origin_cert?`: boolean; `sni_name?`: string; `health?`: object; `max_fails?`: integer; `fail_timeout_s?`: integer; `connect_timeout_s?`: integer; `read_timeout_s?`: integer  

**`GET /api/v1/waf/backends`** — Same as GET /waf/sites/{id}/backends, looked up by hostname — a protected site's hostname or a proxied record's name (resolved to the site that protects it). Raises 404 when no site serves the hostname.  
Access: signed-in user.  
Parameters: `hostname` (query, string, required)  

**`GET /api/v1/waf/sites/{site_id}/backends`** — The Backends panel of a hostname: the site, every hostname/proxy record served by it, its pools (default pool = the domain's backends; others for routes) with the effective origins (from the linked shared backend group when set), each origin's live health per gateway (up/down/partial/unknown), request share and 5xx rate over the last 5 minutes, balancing method, health-check settings, failover order and the routes using the pool; the ordered routes; the shared backend groups available; the gateways and which of them run health probes (8.9); hints. Creates the default pool when missing. Raises 404 for an unknown site.  
Access: signed-in user.  
Parameters: `site_id` (path, integer)  

**`POST /api/v1/waf/sites/{site_id}/backends/test`** — Test button: asks a gateway (the given one, else the first online 8.9 node serving the site) to request the hostname through its own nginx and report the status, latency, request id and the origin that answered (from its access log). Returns the queued command and the gateway to poll (GET /waf/admin/nodes/{id}/ commands; the agent answers within ~10–20 s). Admin only. Raises 404 for an unknown site, 400 for a bad path or when no online 8.9 gateway can run the test.  
Access: admin or analyst.  
Parameters: `site_id` (path, integer); body: `path?`: string; `host?`: string; `gateway_id?`: integer; `scheme?`: string  

### WAF gateway link

**`POST /api/v1/waf-cloud/bootstrap`** — Exchanges a one-time code for the node's gateway token — exactly once: the code is burnt atomically, a new gateway token is issued (only its hash is stored; an earlier token of the gateway stops working) and a bootstrap key for progress reports and the GeoIP download (6 h). Returns {token, key, node_name, setup_args, control_url} or, with format=env, the same as shell assignments for the installer. 404 with one generic message for unknown / used / expired codes.  
Access: signed-in user.  
Parameters: `format` (query, string, default json); body: `code`: string  

**`GET /api/v1/waf-cloud/bootstrap.sh`** — The one-line installer (bash) with RADIS's address and the one-time code filled in. Fetching it does not use the code up — the script's token exchange does. 404 with the same message for an unknown, used or expired code (nothing else is revealed).  
Access: signed-in user.  
Parameters: `code` (query, string)  

**`GET /api/v1/waf-cloud/bootstrap/geoip`** — X-Bootstrap-Key: names of the GeoIP .mmdb files the server holds (one per line; empty when none — mount ./gateway/geoip at /app/gateway/geoip or set WAF_GEOIP_DIR).  
Access: signed-in user.  
Parameters: `x-bootstrap-key` (header, string)  

**`GET /api/v1/waf-cloud/bootstrap/geoip/{name}`** — X-Bootstrap-Key: one GeoIP database file. Raises 401 / 404.  
Access: signed-in user.  
Parameters: `name` (path, string); `x-bootstrap-key` (header, string)  

**`POST /api/v1/waf-cloud/bootstrap/progress`** — Installer phase report (X-Bootstrap-Key): token, packages, package, geoip, setup, done — recorded on the job's timeline; ok=false fails the job with the installer's message (the tail of setup-waf.sh's output). 401 for a missing / expired key.  
Access: signed-in user.  
Parameters: `x-bootstrap-key` (header, string); body: `phase`: string; `ok?`: boolean; `message?`: string  

**`GET /api/v1/waf-gateway/bundle`** — Called by a gateway node (X-Gateway-Token) to fetch its configuration bundle — its HA group's sites only when it is in a group; records the served version (and when it changed), the geoip flag and agent version, and returns 304 when have matches the current version. The version is a hash of the rendered files and only changes when the configuration does. node=true (v8.8 agents) returns the node-independent bundle that is identical on every node of a group; an 8.9 agent additionally gets pools with an active health check as node include files (upstreams.json carries the origins it must probe). The body also carries `manifest` (served / not served per site with the reason) and `built_by` (API container hostname, pid, version), neither part of the hash, plus a last "info:" line naming the API instance and the served sites so the gateway's log shows them. New bundle warnings are written to the gateway's log. v9.0: every time a bundle is built for the node (also when the answer is 304) its manifest (site_id, hostname, served, reason, https, certificate per site) and version are stored as the gateway's served_manifest / served_manifest_version. Raises 400 on an invalid control_url and 500 (logged for the console) when the configuration fails the render self-check — the gateway then keeps its running configuration.  
Access: gateway token.  
Parameters: `have` (query, string); `geoip` (query, boolean, default False); `control_url` (query, string); `node` (query, boolean, default False) — v8.8 node: node-independent bundle (GeoIP/ACME from node includes); `agent_version` (query, string); `x-gateway-token` (header, string)  

**`POST /api/v1/waf-gateway/events`** — Called by a gateway node (X-Gateway-Token) with a batch of observations; classifies each into a WAF event row for a known protected site (others are skipped) and counts them on the gateway. The country is the gateway's GeoLite2 ISO code (v8.9 gateways also send city, ASN and AS organisation, stored as src_city / src_asn / src_asn_org); when it is missing or not a valid code ('', '-', '??') the server fills it from its own lookup — cached / local-database answers at once, other public IPs in the background (the request never waits on the network) — and otherwise stores NULL (shown as Unknown). A forwarded-for style client_ip list keeps its first address. Raises 413 for more than 2000 events.  
Access: gateway token.  
Parameters: `x-gateway-token` (header, string); body: GatewayEvent[]  

**`POST /api/v1/waf-gateway/logs`** — Called by a gateway node (X-Gateway-Token) with buffered gateway-side log entries, oldest first: nginx error-log lines, config sync / nginx -t / reload results, certificate and GeoIP problems, and since v9.0 kind "container" (the container's own output, repeats folded with count and detail.first_ts / last_ts) and kind "connectivity" (one record per outage between the node and RADIS with its diagnosis and fix). Entries buffered during an outage keep their original time (clamped to the last 30 days). Unknown kinds become "agent", unknown levels "error"; messages are cut at 4000 characters and details at 16 KB. Raises 413 for more than 500 entries.  
Access: gateway token.  
Parameters: `x-gateway-token` (header, string); body: GatewayLog[]  

**`GET /api/v1/waf-gateway/package`** — Called by update-gateway.sh on a node (X-Gateway-Token): the gateway package this server ships, as tar.gz with its version in the X-Gateway-Version header. Raises 404 when this installation has no gateway folder.  
Access: gateway token.  
Parameters: `x-gateway-token` (header, string)  

**`POST /api/v1/waf-gateway/rollups`** — Called by a gateway node (X-Gateway-Token) with per-minute traffic rollups per site aggregated from its access log (all requests, not only attacks). Rows are merged into one row per minute, gateway and site, so a minute may be sent in several parts (live updates, late log lines). v8.9 agents also send the analytics dimensions (`dims`: top-20 maps per dimension, merged and kept to 25 keys), the per-path `endpoints` table, cache / origin / served-by / visitor counters; a v8.8 agent's rollups store zeros for those. Raises 413 for more than 2000 rollups.  
Access: gateway token.  
Parameters: `x-gateway-token` (header, string); body: TrafficRollup[]  

**`POST /api/v1/waf-gateway/status`** — Called by a gateway node (X-Gateway-Token) every sync to report the applied bundle version, its last sync result and consecutive failures, an error (with the nginx -t output), nginx and agent version, GeoIP database state, HA role and stats; updates the gateway's status to online or error. 8.9 agents also send `load` (CPU %, memory, connections, requests/s → waf_node_metrics), `ha` (keepalived state/priority and whether the host helper accepts commands), `origins` (active health probe per origin; up/down changes go to WAF → Logs), `origins_traffic` (requests / 5xx per origin in the last 5 min) and `command_results`. When nginx rejected the bundle because an upstream hostname does not resolve ("host not found in upstream"), that hostname is left out of the next bundles (with a warning) so the rest of the configuration can load. v9.0 agents send `serving` (site_id, hostname, https of every site the running nginx serves, with serving_version) → stored as serving / serving_version / serving_at; for an older agent, when the version it runs equals the version of the last manifest served to it, the served items of that manifest are taken as serving. `connectivity` (last outage with its diagnosis and fix, outages in the last 24 h, seconds of the current failure) is stored as the gateway's connectivity. Returns the gateway package version this server ships and the `commands` queued for this node (ha_priority, failover, fetch, probe_now).  
Access: gateway token.  
Parameters: `x-gateway-token` (header, string); body: `version?`: string; `ok?`: boolean; `error?`: string; `nginx_version?`: string; `stats?`: object; `agent_version?`: string; `sync?`: object; `geo?`: object; `node?`: object; `load?`: object; `ha?`: object; `origins?`: object[]; `origins_traffic?`: object; `command_results?`: object[]; `serving?`: object[]; `serving_version?`: string; `connectivity?`: object  

**`POST /api/v1/waf-gateway/timings`** — Called by a WAF gateway node (X-Gateway-Token) with a batch of per-request timing records; stores valid ones as gateway requests and their evidence lines as request evidence. Raises 413 for more than 5000 records.  
Access: gateway token.  
Parameters: body: GatewayTiming[]  

**`GET /api/v1/waf-gateway/update-script`** — v9.15.1, called on a node (X-Gateway-Token): the update-gateway.sh this server ships, as text. A node whose own copy is older (for example one that cannot update a gateway that systemd runs) fetches this one first. Raises 404 when this installation has no gateway folder.  
Access: gateway token.  
Parameters: `x-gateway-token` (header, string)  

**`GET /api/v1/waf-gateway/version`** — Called by a gateway node (X-Gateway-Token): the gateway package version this server ships and the version the node last reported.  
Access: gateway token.  
Parameters: `x-gateway-token` (header, string)  

### Response

**`GET /api/v1/response/actions`** — Response action history (v9.1): every kill / trace / block an operator ran, newest first — kind, agent, target (pid, name, hash, path, ip), actor, result (ok / partial / failed / refused / offline), one-line summary, the agent's full reply and the trace id. Filter by `agent_name` and `kind`; `hours` bounds the window. v9.3: actions on the caller's agents only (counts too).  
Access: signed-in user.  
Parameters: `agent_name` (query, string); `kind` (query, string) — kill | trace | block | deny_list; `hours` (query, integer, default 168); `limit` (query, integer, default 100)  

**`POST /api/v1/response/block`** — Block one address or many: IPs, CIDR ranges and (v9.1) IP ranges such as `10.0.0.1-10.0.0.50`, which are expanded to CIDRs — up to 50 000 entries in one request. The answer carries one result per entry (`results`: entry, the addresses it became, or its error). Invalid entries make the request fail with 400 unless `skip_invalid` is set, in which case the valid ones are blocked and the bad ones are only reported. `direction` (inbound / outbound / both, default both) and `scope` (all agents / groups / specific agents / none = perimeter only, default all) decide what the endpoint agents drop; `expires_hours` (v9.1) releases the block automatically (the response engine sweeps every minute). Blocking an address that is already blocked updates its direction, scope and expiry. The changed lists are pushed to the affected agents over MQTT (`ip_block`) in the background; `endpoint_agents` says how many were targeted. 400 on invalid input.  
Access: signed-in user.  
Parameters: body: `ip?`: string; `ips?`: string[] — several IPs / CIDR ranges at once; `reason?`: string; `deny_on_sites?`: boolean; `direction?`: string — inbound | outbound | both (endpoint enforcement; default both); `scope?`: string — all | groups | agents | none (default all); `scope_groups?`: string[] — agent group names when scope=groups; `scope_agents?`: string[] — agent names when scope=agents; `expires_hours?`: integer — v9.1: release automatically after this many hours (none = until unblocked); `skip_invalid?`: boolean — v9.1: block the valid entries and report the bad ones per entry instead of refusing the whole request  

**`GET /api/v1/response/blocking/item`** — One blocked item in full for the drill-down drawer: the enforcement matrix — every WAF gateway (state applied / pending / offline / error / no_geoip with served and applied bundle versions and times), every site (mode, how it blocks: blocklist, ip_acl, geo_block, custom, managed kind; enforced or the reason not), every endpoint agent in scope (enforced / pending / offline / error / partial / skipped with backend, rule count, last report, agent version) or the email policy server — plus the attempt timeline (hourly buckets of WAF and endpoint attempts over `hours`) and the latest attempts. 404 when the key is not blocked (recently unblocked items are returned with state `unblocked`).  
Access: signed-in user.  
Parameters: `key` (query, string, required) — item key, e.g. ip:203.0.113.7, country:RU, software:12; `hours` (query, integer, default 168)  

**`GET /api/v1/response/blocking/items`** — One row per blocked item in the whole platform — blocklist IPs/CIDRs (and addresses only on a site deny list), geo-blocked countries, blocked paths (custom rules), managed attack categories set to block, software blocks, AI-provider blocks (catalog and per-workstation policies) and email sender/domain/IP blocks — each with what/type, who blocked it and when (row or audit log), reason, direction and scope, expiry, its enforcement state and summary ("2 gateways · 3 sites", "4 agents"), the reasons when nothing enforces it (scope none, site in monitor mode, no gateway serving the site, agent older than v8.8, no GeoIP database, no email connector …), the attempts blocked since the block (WAF events + endpoint drops + software / AI events, email list hits) with the last attempt time, and short per-gateway / per-agent state lists, plus `antivirus` (v9.1): the result per antivirus connector of the pushed indicator (ok / error / unsupported reason, vendor reference, time) for IP and software-hash items. `include_unblocked` (or status=unblocked) adds the items released in the last 24 h with who/when and the snapshot needed to re-block them. Sorted worst first (not enforced, partial, pending, enforced), then by attempts. Paginated.  
Access: signed-in user.  
Parameters: `type` (query, string) — ip | country | path | category | software | ai_provider | email; `q` (query, string); `status` (query, string) — enforced | partial | pending | not_enforced | unblocked; `include_unblocked` (query, boolean, default False) — also list items unblocked in the last 24 h; `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`GET /api/v1/response/blocking/overview`** — KPIs for the Blocking dashboard, computed from the existing tables (no new source of truth): blocked items by type (ip, country, path, category, software, ai_provider, email) and by enforcement state (enforced / partial / pending / not_enforced), attempts blocked today across WAF events, endpoint drops, software and AI block events, the endpoint agents' enforcement summary (enforced / pending / offline / error), WAF gateways in sync / offline / error, protected sites (served, in enforce mode) and how many items were unblocked in the last 24 h.  
Access: signed-in user.  

**`POST /api/v1/response/blocking/reblock`** — Undo of an unblock: restores items from the snapshots `/blocking/unblock` returned (IP back on the blocklist and the deny lists it was on with its direction/scope, country back on the geo lists, path rules re-created, categories back to block, software block re-activated, AI policy back to block, email entry re-added), pushes the endpoint / AI policies (and IP / hash indicators to the antivirus connectors, v9.1) and audits each item (`response.blocking.reblock`). 400 for a snapshot without type/value, 403 for view-only users.  
Access: signed-in user.  
Parameters: body: `snapshots`: object[] — snapshots returned by /blocking/unblock  

**`POST /api/v1/response/blocking/unblock`** — Unblocks the given items EVERYWHERE they are enforced: an IP leaves the global blocklist and every site's deny list (containment.release_ip) and the endpoint agents in its scope receive their new list; a country leaves every geo-block list; a path's custom rules are deleted; a category drops to alert on every site; a software block is released and removed on its agents; an AI-provider block is lifted from the catalog or the workstation policy (the agents receive the new policy); an email entry leaves the block list; IP and hash indicators are removed at the antivirus connectors (v9.1). Each item is audited (`response.blocking.unblock`, with the operator and a snapshot used by Undo) and returned with where it was removed and the snapshot. 400 for a malformed key, 403 for view-only users; keys that are not blocked are reported as `released: false`.  
Access: signed-in user.  
Parameters: body: `keys`: string[] — item keys (type:value)  

**`GET /api/v1/response/blocklist`** — Everything that is denied: global blocklist rows (with the sites that also deny them) plus addresses that are only on a site's IP deny list. v8.8: each row carries its endpoint direction and scope, an enforcement summary over the agents in scope (targeted / enforced / pending / offline / error / partial / skipped) and the attempts the agents' firewalls dropped in the last 24 h.  
Access: signed-in user.  
Parameters: `include_released` (query, boolean, default False)  

**`POST /api/v1/response/deny-list`** — "Add to deny list" from a drill-down: hands the indicator to the threat area's policy engine (`POST /threat/indicators`, type ip | cidr (v9.3, from the subnet drill-down) | domain | sha256 | path) and records the action. When that endpoint is not installed (404 / 405) the answer says so plainly (`available: false`) instead of failing; 400 for an unknown type, 403 for view-only users.  
Access: signed-in user.  
Parameters: body: `type`: string — ip | cidr | domain | sha256 | path; `value`: string; `reason?`: string; `agent_name?`: string  

**`GET /api/v1/response/endpoint`** — Endpoint IP-block enforcement per agent: group, online state, how many blocklist entries (inbound / outbound) and software rules its effective policy holds, whether it confirmed the current list (in sync), its firewall backend (windows-firewall / nftables / iptables), rule count, last error (e.g. firewall turned off) and warnings, plus the agent groups (for the block scope picker) and the agents' dropped attempts in the last 24 h.  
Access: signed-in user.  

**`POST /api/v1/response/endpoint/push`** — Re-sends the effective endpoint blocklist now (`ip_block` over MQTT) to one agent, or to every enrolled agent when `agent_name` is omitted, waits up to 15 s for the replies and returns per agent whether it answered and what it enforced. Agents that do not answer apply the list when they reconnect. 404 for an unknown agent; 403 for view-only users.  
Access: admin.  
Parameters: body: `agent_name?`: string  

**`GET /api/v1/response/firewall-commands`** — Copy-paste block rules for perimeter devices and hosts without an agent: one IP, or the whole active blocklist. Host rules (Linux iptables, Windows netsh) follow each entry's direction (inbound → INPUT / dir=in, outbound → OUTPUT / dir=out).  
Access: signed-in user.  
Parameters: `ip` (query, string)  

**`GET /api/v1/response/ip/{ip}`** — Returns everything known about one IP for the last `hours`: geo, per-process network activity with process identity, files changed on those agents during the connection window, recent connections, firewall verdicts, WAF events, AI flows and its block state across the blocklist and site deny lists. When a blocklist entry covers the address, `endpoint` gives its direction and scope, each in-scope agent's enforcement (enforced / pending / offline / error / partial / skipped, with backend and error text) and the attempts the agents' firewalls dropped since the block: per-direction timeline, by agent, by agent → process, latest rows. v9.3: `host_agents` are the enrolled agents that own the address (machine name, OS, online — the pivot to the desktop drill-down), `subnet` its /24 (IPv4) or /64 (IPv6), `private`, and `ports` the destination ports seen on it (endpoint connections and firewall syslog counts, `listening` when an agent at this address listens on it).  
Access: signed-in user.  
Parameters: `ip` (path, string); `hours` (query, integer, default 24)  

**`POST /api/v1/response/kill`** — Terminates a process on one agent (`kill_process` over MQTT): by `pid` (with `create_time` the agent refuses when the pid was reused), by `process_name` (every instance), `sha256` or `path`; `tree` takes the children too. Windows: TerminateProcess; Linux: SIGTERM then SIGKILL after 3 s. The agent never kills itself or a system-critical process (reported under `refused`). The outcome is recorded in `response_actions` (shown in the Blocking dashboard history and on the agent page) and audited as `response.kill`. With `block_after` a software block (`block_run`, scoped to this agent unless `block_scope` says otherwise) is created from the killed program's sha256 / path so it cannot start again. 400 without a selector, 403 for view-only users, 404 for an unknown agent; an offline agent gives result `offline` (HTTP 200 — the action is recorded). v9.3: needs write on Response actions; 403 for an agent outside the caller's organization / scope, and users limited to part of the agents can only scope the follow-up block to agents they see (not all / groups).  
Access: signed-in user.  
Parameters: body: `agent_name`: string; `pid?`: integer — one process; with create_time only when it is still the same one; `create_time?`: number — the process's create_time the console saw (epoch seconds); `process_name?`: string — every running instance of this file name; `sha256?`: string — every process whose executable has this hash; `path?`: string — every process started from this executable; `tree?`: boolean — also terminate the children; `reason?`: string; `block_after?`: boolean — also create a software block (block_run) so it stays dead; `block_scope?`: string — all | groups | agents for the block (default: this agent only); `block_scope_groups?`: string[]; `block_scope_agents?`: string[]  

**`GET /api/v1/response/policy`** — Returns the admin automation policy: auto_block_bots, bot_threshold, window_minutes, raise_alert and who last updated it.  
Access: signed-in user.  

**`PUT /api/v1/response/policy`** — Updates the automation policy fields present in the body (auto_block_bots, bot_threshold, window_minutes, raise_alert) and records the editor. Raises 403 unless the caller is an admin.  
Access: admin.  
Parameters: body: `auto_block_bots?`: boolean; `bot_threshold?`: integer; `window_minutes?`: integer; `raise_alert?`: boolean  

**`GET /api/v1/response/processes`** — The processes telemetry saw on one agent in the last `hours` — one row per (name, path, pid, user, sha256) with first / last seen, event count and the last action telemetry reported (started / stopped …) — the Kill / Trace targets of the agent page. 404 for an unknown agent.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `hours` (query, integer, default 24)  

**`GET /api/v1/response/software`** — Blocked software: every rule (active, or also released/expired with `include_released`) with what it blocks, its scope, a per-agent enforcement summary (enforced / pending / offline / error / partial) and the enforcement events (killed, blocked start, blocked connection …) of the last 24 h.  
Access: signed-in user.  
Parameters: `include_released` (query, boolean, default False)  

**`POST /api/v1/response/software-blocks/bulk`** — v9.1 bulk software block: creates one rule per program in ONE request (one commit, one audit entry, one push to the agents) for a list pasted or imported in the console. Each entry is a program file name (`anydesk.exe` — matched in any folder and version), a full path or a sha256 (`entries`, classified by shape) or an explicit `items` identity. Every rule gets the same options: network access (`block_network`, `net_direction`, all traffic or `net_ips`) and/or running it (`block_run`, `block_by_name`, `remove_exec_bit`), scope, reason and `expires_hours`. Per-entry results: created rule id, `duplicate` when an active rule already matches it, or the error — the RADIS-Agent and system-critical programs are refused here (no override in bulk: block them one by one with the admin confirmation). With `skip_invalid` (default) the good entries are created and the bad ones reported; without it any bad entry fails the request with 400. Admin/analyst only (403).  
Access: admin.  
Parameters: body: `entries?`: string[] — program names / paths / sha256, one per entry; `items?`: SoftwareBulkItem[]; `block_network?`: boolean; `net_direction?`: string — inbound | outbound | both (default both); `net_target?`: string — all | ips; `net_ips?`: string[] — addresses / CIDRs / ranges when net_target=ips; `block_run?`: boolean; `block_by_name?`: boolean; `remove_exec_bit?`: boolean; `match_name?`: boolean; `scope?`: string; `scope_groups?`: string[]; `scope_agents?`: string[]; `reason?`: string; `expires_hours?`: integer; `skip_invalid?`: boolean — create the valid rules and report the rest per entry; false = refuse the whole request when any entry is bad  

**`POST /api/v1/response/software-disable/apply`** — v9.27.0 - stops a program for good on one Linux agent (`software_disable`, mode apply), in this order: the start entries named in `items` are switched off (a cron / shell line is commented out with a marker, a systemd unit is stopped, disabled and its file renamed; a copy of every changed file is kept on the agent), with `kill` the launching shells and the running instances are killed, with `lock_file` the program file loses every permission and is made immutable (it is not deleted). `reply.steps` lists each step with ok and detail; `still_running` and `remaining` say what is left; `reply.id` is what undo needs. Recorded in the response history (kind `disable`) and audited as `response.software_disable.apply`. Same access rules as the scan.  
Access: signed-in user.  
Parameters: body: `agent_name`: string; `path`: string — the program file's full path on the agent; `items?`: string[] — ids of the start entries (from the scan) to switch off; `kill?`: boolean — kill the running instances and the shells that launch it; `lock_file?`: boolean — remove every permission from the program file and make it immutable; `reason?`: string  

**`POST /api/v1/response/software-disable/scan`** — v9.27.0 - asks one Linux agent what runs a program and what keeps starting it (`software_disable`, mode scan). Nothing is changed on the machine. `reply` holds `processes` (running instances with their parents and the addresses they talk to), `launchers` (other processes that name the program on their command line), `findings` [{id, kind (cron | shell | systemd | autostart | initscript), file, line, text, user, action}] - every entry that would start it again, `files` next to it when it lies in a private folder, `file` (mode, immutable, executable) and `remotes`. A line counts when it names the program's full path, or - only for a program in a private folder (inside a home folder, /tmp, /var/tmp, /dev/shm) - that folder. The agent refuses its own executable and system-critical programs. Admin or analyst with write on Response actions; 404 for an unknown agent; an agent that does not answer gives result `offline`; agents older than 9.27.0 say so.  
Access: signed-in user.  
Parameters: body: `agent_name`: string; `path`: string — the program file's full path on the agent  

**`POST /api/v1/response/software-disable/undo`** — v9.27.0 - puts back what one apply changed on the agent (`id` from its reply): the commented lines, the renamed unit files (not started and not enabled again) and the program file's permissions. Recorded (kind `disable`) and audited as `response.software_disable.undo`. Same access rules as the scan.  
Access: signed-in user.  
Parameters: body: `agent_name`: string; `id`: string; `reason?`: string  

**`POST /api/v1/response/software/block`** — Blocks a program on the endpoints in scope: its network access (`block_network`: all traffic, or only `net_ips` / the IPs XDR saw for `net_country`, in `net_direction`) and/or running it (`block_run`; Windows also by image name via IFEO when `block_by_name`; Linux optionally removes the execute bit). Identity is sha256 and/or path. The rule is pushed to the agents with the IP blocklist (`ip_block` command). Refuses the RADIS-Agent itself; system-critical programs need `allow_critical` from an admin with `confirm` equal to the program name. Identity may also be a file name alone (`name`=chrome.exe, or a path without a folder): such a rule, and any rule with `match_name`, makes the agents match every program of that file name in any folder and any version (self-updating or per-user installs such as Chrome). v9.1: a rule with a sha256 is also pushed to the antivirus connectors that can block a hash (`antivirus_push`). 400 on invalid input, 403 for view-only users or a non-admin override.  
Access: admin.  
Parameters: body: `name?`: string — display name, e.g. chrome.exe; `sha256?`: string; `path?`: string; `scope?`: string — all | groups | agents (default all); `scope_groups?`: string[]; `scope_agents?`: string[]; `match_name?`: boolean — agents also match running programs by file name, in any folder and any version (always on when only a name is given); `block_network?`: boolean; `net_direction?`: string — inbound | outbound | both (default both); `net_target?`: string — all | ips | country; `net_ips?`: string[] — addresses / CIDRs when net_target=ips; `net_country?`: string — ISO code when net_target=country: the IPs XDR saw for it; `net_country_minutes?`: integer; `block_run?`: boolean; `block_by_name?`: boolean — Windows: also block by image file name (IFEO); `remove_exec_bit?`: boolean — Linux: also remove the execute permission; `allow_critical?`: boolean — admin override for system-critical programs; `confirm?`: string — must equal the program name when allow_critical is used; `reason?`: string; `expires_hours?`: integer  

**`POST /api/v1/response/software/preview`** — Impact and safety check before blocking a program: which agents ran it or used the network with it in the last 24 h (from process / network telemetry, matched by sha256 or path — and by file name with `match_name` or when only a name such as chrome.exe is given), how many of them the chosen scope covers, whether it is the RADIS-Agent (never blockable) or a system-critical program (needs an admin override), and the active rules that already match it.  
Access: signed-in user.  
Parameters: body: `name?`: string — display name, e.g. chrome.exe; `sha256?`: string; `path?`: string; `scope?`: string — all | groups | agents (default all); `scope_groups?`: string[]; `scope_agents?`: string[]; `match_name?`: boolean — agents also match running programs by file name, in any folder and any version (always on when only a name is given)  

**`GET /api/v1/response/software/{rule_id}`** — One software block: the rule, each in-scope agent's enforcement (status, network/run parts, paths the agent found it at, instances killed, notes such as Linux limitations) and its enforcement events in the last `hours`. 404 if unknown.  
Access: signed-in user.  
Parameters: `rule_id` (path, integer); `hours` (query, integer, default 168)  

**`POST /api/v1/response/software/{rule_id}/unblock`** — Releases a software block: the agents in its scope receive their new policy and remove everything it installed (per-program firewall rules, IFEO entries, restored execute permission, address drops); the antivirus connectors are asked to remove the hash indicator (v9.1). 404 if unknown, 409 if already released.  
Access: admin.  
Parameters: `rule_id` (path, integer)  

**`POST /api/v1/response/trace`** — Builds and saves a trace. For a process (`agent_name` + `pid` or `process_name`): the agent's live snapshot (`trace_process` over MQTT: tree, connections, open files, modules, DNS names, and `seconds` of per-second connection / file deltas) merged with the stored history of that process on that agent over `hours` — process events with parent names, network events grouped per remote address (hits, bytes, denied, country, block state), file events of the same user on that agent, auth events of that user, WAF events from the agent's address, enforcement events and earlier response actions — as one ordered timeline plus Network / Files / Tree tabs. For an address (`ip`): every agent and process that talked to it, WAF hits, firewall verdicts and files changed on the involved agents, with the process list as Kill / Trace targets. An offline agent (or one older than 9.1) gives a history-only trace with `live_error` set — never an error. The trace is stored in `response_traces` (re-read with GET /response/trace/{id}) and recorded in `response_actions`; audited as `response.trace`. 400 without a target, 404 for an unknown agent. v9.3: needs write on Response actions; 403 for an agent outside the caller's organization / scope; address traces (which span every agent) only for users who see the whole Default organization or all organizations.  
Access: signed-in user.  
Parameters: body: `agent_name?`: string; `process_name?`: string; `pid?`: integer; `create_time?`: number; `ip?`: string — trace an address instead of a process; `seconds?`: integer — live sampling window on the agent (connection / file deltas); `hours?`: integer — how far back the stored history goes; `live?`: boolean — ask the agent for a live snapshot (history only when false)  

**`GET /api/v1/response/trace/{trace_id}`** — Re-reads a saved trace exactly as it was built (header, timeline, network, files, tree, live snapshot, live_error). 404 if unknown or (v9.3) of an agent outside the caller's organization / scope.  
Access: signed-in user.  
Parameters: `trace_id` (path, integer)  

**`GET /api/v1/response/traces`** — Saved traces, newest first (id, kind, agent, process / pid or ip, who, when, live or why not, event count) — without the timelines. Filter by `agent_name` or `ip`. v9.3: traces of the caller's agents only.  
Access: signed-in user.  
Parameters: `agent_name` (query, string); `ip` (query, string); `limit` (query, integer, default 50)  

**`GET /api/v1/response/traces/{trace_id}/export`** — Downloads a saved trace (POST /response/trace saves every trace) in one format: `pdf` (landscape A4: title, entity, agent, who traced it and when, live or why not, summary, process tree, network, files, the processes for an address trace, and the timeline — at most 1 500 timeline rows, the PDF says when it cut), `csv` (a ZIP of one CSV per section: summary, tree, network, files, processes for an address trace, timeline — each with its own columns, UTF-8 with BOM for Excel), `json` (the trace exactly as stored) or `html` (one self-contained page with the same tables). Every export is audited (`response.trace.export`). 400 for an unknown format, 404 for an unknown trace.  
Access: signed-in user.  
Parameters: `trace_id` (path, integer); `format` (query, string, default pdf) — pdf | csv | json | html  

**`GET /api/v1/response/traffic-lists`** — v9.28.0 - the URL lists and address lists. `lists` [{id, name, kind (url | address), address_type (IP | FQDN), action (deny | allow), description, enabled, direction, scope, scope_groups, scope_agents, scope_label, count, on_agents (entries an agent can enforce), cloud_only (entries only a cloud firewall can - a wildcard host or a path), cloud (pushes to Oracle Cloud firewall policies), created_by, updated_by, ...}], `limits` {url_lists, urls, ip_addresses, fqdns: {used, max}; per_url_list, per_address_list} and `groups` (agent group names for the scope picker). Entries themselves come with GET /traffic-lists/{id}.  
Access: signed-in user.  

**`POST /api/v1/response/traffic-lists`** — v9.28.0 - creates a URL list or an address list. `entries`: one per line; URLs without the protocol (wildcards * and ^), or IPv4 / IPv6 addresses and CIDR blocks (address_type IP), or host names (address_type FQDN) - IP and FQDN are never mixed in one list. 400 names the line that is wrong, or the limit that would be passed: 1,000 URL lists, 1,000 URLs per list, 25,000 URLs in total; 1,000 addresses per list, 20,000 IP addresses and 2,000 FQDNs in total. An enabled list with a scope reaches the agents at once. Admin or analyst; audited as `traffic_list.create`.  
Access: signed-in user.  
Parameters: body: `name`: string; `kind`: string; `address_type?`: string — for kind address: IP or FQDN, never mixed; `action?`: string; `description?`: string; `entries`: string — one URL or address per line; `enabled?`: boolean; `direction?`: string — on agents: inbound | outbound | both; `scope?`: string — which agents enforce it: all | groups | agents | none (cloud only); `scope_groups?`: string[]; `scope_agents?`: string[]; `agent_paths?`: boolean — URL lists: agents drop the whole host for a URL with a path (a host firewall cannot see paths)  

**`GET /api/v1/response/traffic-lists/cloud/accounts`** — v9.28.0 - the Oracle Cloud accounts (Administration > Cloud) a list can be pushed with: [{id, name, region, compartment_ocid}]. No key material.  
Access: signed-in user.  

**`GET /api/v1/response/traffic-lists/cloud/policies`** — v9.28.0 - reads the Network Firewall policies of one compartment with that Oracle Cloud account (the account's own compartment unless `compartment_id` is given): [{id, name, state, in_use_by: [firewall names]}]. Read only. Oracle's error is returned as it is (502) - for example when the account's user may not read network firewalls.  
Access: admin or analyst.  
Parameters: `account_id` (query, integer, required); `compartment_id` (query, string)  

**`GET /api/v1/response/traffic-lists/export`** — v9.28.0 - every list of one kind as the JSON file Oracle Cloud's "Import firewall policy components" accepts: URL lists [{name, urls: [{type: "SIMPLE", pattern}]}], address lists [{name, type: IP | FQDN, addresses: [...]}]. Returned as a download (application/json).  
Access: signed-in user.  
Parameters: `kind` (query, string, required); `address_type` (query, string)  

**`DELETE /api/v1/response/traffic-lists/{list_id}`** — v9.28.0 - deletes a list; the agents stop enforcing it at once. A copy pushed to an Oracle Cloud firewall policy stays there (RADIS never deletes in the cloud) - the answer names those policies. Audited as `traffic_list.delete`.  
Access: signed-in user.  
Parameters: `list_id` (path, integer)  

**`GET /api/v1/response/traffic-lists/{list_id}`** — v9.28.0 - one list with its `entries`, `plan` (the entries agents cannot enforce, each with `why`), and `agents`: every agent in the list's scope with status (enforced | pending | offline | error | skipped ...), firewall backend, note, and for host names `domains` {name: {addresses, error}} as that agent resolved them; `domains_supported` false means the agent is older than 9.28.0 and enforces the addresses only. v9.29.0: `notes` (entries enforced more widely than written: the whole host for a URL with a path), wildcard hosts in `domains` as {pattern: true, matches {name: [addresses]}, error (no readable DNS cache)}, and `patterns_supported` false when the agent is older than 9.29.0.  
Access: signed-in user.  
Parameters: `list_id` (path, integer)  

**`PUT /api/v1/response/traffic-lists/{list_id}`** — v9.28.0 - replaces a list (name, action, entries, scope, direction, enabled). The kind cannot be changed. Same validation and limits as create; the agents in the old and the new scope get the change at once. A copy already pushed to Oracle Cloud is NOT changed by this - push again. Audited as `traffic_list.update`.  
Access: signed-in user.  
Parameters: `list_id` (path, integer); body: `name`: string; `kind`: string; `address_type?`: string — for kind address: IP or FQDN, never mixed; `action?`: string; `description?`: string; `entries`: string — one URL or address per line; `enabled?`: boolean; `direction?`: string — on agents: inbound | outbound | both; `scope?`: string — which agents enforce it: all | groups | agents | none (cloud only); `scope_groups?`: string[]; `scope_agents?`: string[]; `agent_paths?`: boolean — URL lists: agents drop the whole host for a URL with a path (a host firewall cannot see paths)  

**`POST /api/v1/response/traffic-lists/{list_id}/cloud-push`** — v9.28.0 - writes one list into an Oracle Cloud Network Firewall policy under the list's name: created, or its entries replaced when a list of that name is there. v9.29.0: with `with_rule` (the default) the security rule "radis-<list name>" is created or updated too - DROP for a deny list, ALLOW for an allow list, matching the URL list, or the address list as destination (source for direction inbound); a new rule is placed first in the policy. RADIS never clones a policy and never changes a firewall. Oracle refuses changes to a policy that a firewall uses: that answer is returned in `error` as it is. Returns {ok, action (created | updated), error, status, entries, rule {ok, action, name, error, note}}; the result is kept on the list (`cloud`). Admin only; audited as `traffic_list.cloud_push`.  
Access: admin or analyst.  
Parameters: `list_id` (path, integer); body: `account_id`: integer — an Oracle Cloud account from Administration > Cloud; `policy_id`: string; `policy_name?`: string; `with_rule?`: boolean — also create / update the security rule that drops (deny) or allows (allow) the list's traffic  

**`POST /api/v1/response/unblock`** — Release from the blocklist AND from every site's IP deny list (a block made from a WAF drill-down writes both, so both must be cleared). The agents that enforced it receive their new list over MQTT and remove the firewall rules; the antivirus connectors are asked to remove the indicator (v9.1).  
Access: signed-in user.  
Parameters: body: `ip?`: string; `ips?`: string[] — several IPs / CIDR ranges at once; `reason?`: string; `deny_on_sites?`: boolean; `direction?`: string — inbound | outbound | both (endpoint enforcement; default both); `scope?`: string — all | groups | agents | none (default all); `scope_groups?`: string[] — agent group names when scope=groups; `scope_agents?`: string[] — agent names when scope=agents; `expires_hours?`: integer — v9.1: release automatically after this many hours (none = until unblocked); `skip_invalid?`: boolean — v9.1: block the valid entries and report the bad ones per entry instead of refusing the whole request  

### Detections

**`GET /api/v1/detections/rules`** — Lists every detection rule ordered by category and id with its settings and how often it has fired; default rules are seeded when the table is empty.  
Access: signed-in user.  

**`PATCH /api/v1/detections/rules/{rule_id}`** — Changes a detection rule's enabled flag, severity (1-5) and/or params (merged into the existing ones), records the editor and reloads the engine's rules. Raises 404 when the rule is unknown.  
Access: admin.  
Parameters: `rule_id` (path, string); body: `enabled?`: boolean; `severity?`: integer; `params?`: object  

**`GET /api/v1/detections/status`** — Returns the detection engine status: whether it is enabled, the sweep interval, its counters, and the alert delivery configuration with the last ten delivery log entries.  
Access: signed-in user.  

**`POST /api/v1/detections/test`** — Inject a synthetic scenario and evaluate it right now.  
Access: signed-in user.  
Parameters: body: `scenario`: string; `agent_name?`: string  

### Email security

**`GET /api/v1/email/connectors`** — Lists every email connector (M365, Gmail, mail server) with its config, poll interval, status, last poll/success/error times and message counts; secrets are reported only as set/unset flags, never returned.  
Access: signed-in user.  

**`POST /api/v1/email/connectors`** — Creates an email connector (admin only): validates the kind, config (mailboxes, server IPs, numeric fields, flavor) and secrets, checks the required fields are present, stores the secrets encrypted and writes an audit entry naming which secret keys were set. 422 on any invalid or missing value.  
Access: admin.  
Parameters: body: `name`: string; `kind`: string; `enabled?`: boolean; `poll_seconds?`: integer; `config?`: object; `secrets?`: object  

**`POST /api/v1/email/connectors/test`** — Tests a connector configuration before it is saved, using the kind, config and secrets in the body; when `connector_id` is given, blank fields fall back to that connector's stored config and secrets. Nothing is written. 422 for an unknown kind or invalid config, 404 for an unknown connector_id.  
Access: admin or analyst.  
Parameters: body: `kind`: string; `config?`: object; `secrets?`: object; `connector_id?`: integer  

**`DELETE /api/v1/email/connectors/{cid}`** — Deletes a connector (admin only) and writes an audit entry; the message records it ingested are kept. 404 if the connector does not exist.  
Access: admin.  
Parameters: `cid` (path, integer)  

**`PUT /api/v1/email/connectors/{cid}`** — Updates a connector's name, enabled flag, poll interval, config and/or secrets (admin only); blank secrets keep the stored ones, re-enabling resets a disabled status, and the merged result must still be complete. Writes an audit entry listing the changed fields. 404 if unknown, 422 if invalid.  
Access: admin.  
Parameters: `cid` (path, integer); body: `name?`: string; `enabled?`: boolean; `poll_seconds?`: integer; `config?`: object; `secrets?`: object  

**`POST /api/v1/email/connectors/{cid}/poll`** — Runs one poll of an M365 or Gmail connector immediately: new mail is fetched through the provider's API, scored, and policy actions applied unless the connector is in monitor mode; the result is audited and returned with the refreshed connector. 404 if unknown; 422 for mail-server connectors (fed by syslog).  
Access: admin or analyst.  
Parameters: `cid` (path, integer)  

**`POST /api/v1/email/connectors/{cid}/test`** — Tests a saved connector's connection with its stored credentials (an external API call for M365/Gmail; for a mail server also reports policy-server state and the last 24 h of log/policy records), records an error status on failure, and writes an audit entry. 404 if unknown.  
Access: admin or analyst.  
Parameters: `cid` (path, integer)  

**`GET /api/v1/email/lists`** — Lists allow/block list entries (addresses, domains, IPs) with hit counts and expiry, ordered by list, kind and value; optionally filtered by `list_type`, `kind` and a substring `q` of the value.  
Access: signed-in user.  
Parameters: `list_type` (query, string); `kind` (query, string); `q` (query, string)  

**`POST /api/v1/email/lists`** — Adds many addresses, domains or IPs (pasted text or a list, up to 1000) to the allow or block list with an optional note and expiry, skipping duplicates and flagging values already on the other list, then invalidates the scoring cache and audits the additions. 422 when nothing parseable is given.  
Access: admin or analyst.  
Parameters: body: `list_type`: string; `entries`: any; `note?`: string; `expires_at?`: string; `expires_days?`: integer  

**`POST /api/v1/email/lists/delete`** — Removes up to 1000 allow/block list entries by id in one call, invalidates the scoring cache and writes a single audit entry listing them; ids that do not exist are ignored and the deleted count is returned.  
Access: admin or analyst.  
Parameters: body: `ids`: integer[]  

**`DELETE /api/v1/email/lists/{eid}`** — Removes one allow/block list entry, invalidates the scoring cache and writes an audit entry; 404 if the entry does not exist.  
Access: admin or analyst.  
Parameters: `eid` (path, integer)  

**`PATCH /api/v1/email/lists/{eid}`** — Edits one list entry's note and expiry (`clear_expiry` removes the expiry), invalidates the scoring cache and writes an audit entry; 404 if the entry does not exist.  
Access: admin or analyst.  
Parameters: `eid` (path, integer); body: `note?`: string; `expires_at?`: string; `clear_expiry?`: boolean  

**`GET /api/v1/email/messages`** — Lists email message records newest first, paged, filtered by verdict (comma-separated), direction, sender (address or display name), recipient, connector, quarantine state, source, action status, a time window (`hours`, or `since`/`until`) and free text `q` over subject, sender, message-id, client IP and queue id.  
Access: signed-in user.  
Parameters: `verdict` (query, string); `direction` (query, string); `sender` (query, string); `recipient` (query, string); `connector_id` (query, integer); `q` (query, string); `quarantine_state` (query, string); `source` (query, string); `action_status` (query, string); `hours` (query, integer); `since` (query, string); `until` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 25)  

**`GET /api/v1/email/messages/{mid}`** — Returns one message's full record (headers, auth results, URLs, attachments, score reasons, text body, handling history) plus its connector and a verdict histogram of every message from the same sender domain; 404 if the message does not exist.  
Access: signed-in user.  
Parameters: `mid` (path, integer)  

**`POST /api/v1/email/messages/{mid}/action`** — Applies quarantine, release, delete, junk or release_allow to one message through the connector that holds it (M365/Gmail API call, or the mail server by queue id), records the outcome on the row and writes an audit entry; release_allow also allow-lists the sender. 404 if unknown, 422 for a bad action.  
Access: admin or analyst.  
Parameters: `mid` (path, integer); body: `action`: string; `note?`: string  

**`GET /api/v1/email/overview`** — Returns email security KPIs for the last `hours` (counts by verdict, action and direction, quarantined/released/rejected), a verdict trend bucketed per hour (or per day beyond 72 h), the top 10 targeted recipients and bad senders, every connector's health and policy-server state.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24)  

**`GET /api/v1/email/policy`** — Returns the email policy: per-verdict score thresholds and actions (merged over the defaults), the organisation's own domains, options, who last updated it, and the allowed verdict and action names.  
Access: signed-in user.  

**`PUT /api/v1/email/policy`** — Updates the email policy: any of the per-verdict rules (min_score + action), the org domain list and the options given are validated and saved, the scoring cache is invalidated and a before/after audit entry is written. 422 for an unknown verdict, action, option, non-domain or out-of-range value.  
Access: admin or analyst.  
Parameters: body: `rules?`: object; `org_domains?`: string[]; `options?`: object  

**`GET /api/v1/email/quarantine`** — Lists messages currently held in quarantine, newest first and paged, optionally narrowed by verdict, connector and free text `q`.  
Access: signed-in user.  
Parameters: `q` (query, string); `verdict` (query, string); `connector_id` (query, integer); `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`POST /api/v1/email/quarantine/bulk`** — Applies one action (quarantine, release, delete, junk, release_allow) to up to 500 messages by id, running each through its connector and auditing each one, and returns per-message results with ok/failed counts; ids that do not exist are skipped. 422 for an unknown action.  
Access: admin or analyst.  
Parameters: body: `ids`: integer[]; `action`: string; `note?`: string  

**`GET /api/v1/email/setup`** — Returns copy-paste setup instructions for each connector kind — Entra app registration steps and permissions for M365, service-account and delegation steps for Gmail, and Postfix/Zimbra/rsyslog/Exchange snippets for mail servers — filled in with this server's host, policy port and syslog ports.  
Access: signed-in user.  

**`GET /api/v1/email/status`** — Returns live counters for the email pipeline: poller statistics, policy-server status and the mail-log sink's open transactions, queued lines and dropped count.  
Access: signed-in user.  

**`GET /api/v1/email/top`** — Returns a ranked list for one dimension over the last `hours`: `senders`, sender `domains`, `targets` (recipients, ordered by bad-verdict count) or `bad_senders` (phish/malware/spam only), each with its message count, bad count and max score, capped at `limit`.  
Access: signed-in user.  
Parameters: `dim` (query, string, default senders); `hours` (query, integer, default 168); `limit` (query, integer, default 20)  

### Email authentication

**`GET /api/v1/email/auth/domains`** — Lists the monitored sending domains with their last SPF / DKIM / DMARC check (grade, enforcement stage, number of open issues, the next step) and the totals of the last 30 days of DMARC reports.  
Access: signed-in user.  

**`POST /api/v1/email/auth/domains`** — Adds a sending domain and checks it at once: reads its SPF, DKIM and DMARC records from public DNS and stores the result. Optional DKIM selector names are checked in addition to the usual ones. 422 when the value is not a domain name, 409 when it is already monitored. Audited.  
Access: admin or analyst.  
Parameters: body: `domain`: string; `dkim_selectors?`: string[]  

**`DELETE /api/v1/email/auth/domains/{domain_id}`** — Stops monitoring a domain and deletes its stored DMARC reports and placement tests. Nothing is changed in DNS. Admin only; audited.  
Access: admin.  
Parameters: `domain_id` (path, integer)  

**`GET /api/v1/email/auth/domains/{domain_id}`** — Everything about one domain: the full check (records, issues, next steps with the exact DNS record to publish), and from the DMARC reports of the last `days` days the totals, the daily trend, the sending addresses (busiest first) and the sending report (delivered / spam / refused per receiving provider, plus your own mail server's outbound log when a mail-server connector feeds RADIS).  
Access: signed-in user.  
Parameters: `domain_id` (path, integer); `days` (query, integer, default 30)  

**`PUT /api/v1/email/auth/domains/{domain_id}`** — Replaces the DKIM selector names RADIS checks for the domain and checks the domain again. Audited.  
Access: admin or analyst.  
Parameters: `domain_id` (path, integer); body: `dkim_selectors?`: string[]  

**`POST /api/v1/email/auth/domains/{domain_id}/check`** — Reads the domain's SPF, DKIM and DMARC records from public DNS now and stores the result. DNS changes can take up to their TTL (often an hour) to be visible.  
Access: admin or analyst.  
Parameters: `domain_id` (path, integer)  

**`GET /api/v1/email/auth/domains/{domain_id}/tests`** — The last ten placement tests of a domain with their stored results (does not search the mailbox).  
Access: signed-in user.  
Parameters: `domain_id` (path, integer)  

**`POST /api/v1/email/auth/domains/{domain_id}/tests`** — Starts a placement test: returns a code. A person then sends one ordinary e-mail from the domain, with the code in the subject, to the given mailbox (one that a Microsoft 365 or Google Workspace mail connector can read). RADIS sends nothing itself. GET /email/auth/tests/{id} then reports where the mail landed.  
Access: admin or analyst.  
Parameters: `domain_id` (path, integer); body: `connector_id`: integer; `mailbox`: string  

**`POST /api/v1/email/auth/mailbox/check`** — Reads the reports mailbox now instead of waiting for the hourly pass and stores the new reports. Returns how many report e-mails were read and what happened to the reports in them; 400 with Microsoft's reason when the mailbox cannot be read. Admin only.  
Access: admin.  

**`GET /api/v1/email/auth/reports`** — Lists stored DMARC aggregate reports, newest period first: who sent it, for which domain and period, how many messages it covers and how many passed DMARC.  
Access: signed-in user.  
Parameters: `domain_id` (query, integer); `limit` (query, integer, default 100)  

**`POST /api/v1/email/auth/reports/upload`** — Stores DMARC aggregate reports from uploaded files (.xml, .xml.gz or .zip, up to 200 files of 25 MB). A report is stored only if its domain (or a parent of it) is monitored here; a report already stored is counted as a duplicate. Returns the outcome per file. Audited.  
Access: admin or analyst.  

**`GET /api/v1/email/auth/settings`** — The reports mailbox (the address DMARC reports arrive at, read through a Microsoft 365 mail connector), the outcome of its last read, and the mail connectors that can be chosen.  
Access: signed-in user.  

**`PUT /api/v1/email/auth/settings`** — Sets or clears the reports mailbox. RADIS then reads new DMARC reports from its inbox every hour. Needs a Microsoft 365 mail connector whose app may read that mailbox. Send an empty mailbox to switch it off. Admin only; audited.  
Access: admin.  
Parameters: body: `connector_id?`: integer; `mailbox?`: string  

**`GET /api/v1/email/auth/tests/{test_id}`** — Looks for the test mail of a placement test in the target mailbox's inbox and junk folder. When found, the result says inbox or junk and what the receiving provider decided about SPF, DKIM and DMARC; until then `result` is null (and `error` holds the provider's reason when the mailbox could not be read).  
Access: signed-in user.  
Parameters: `test_id` (path, integer)  

### APM

**`GET /api/v1/apm/alerts`** — Lists up to 100 alerts raised by the APM-* detection rules in the last `hours`, newest first.  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24) — window in hours  

**`GET /api/v1/apm/anomalies`** — Returns metrics whose last complete hour deviates from their 7-day hour-of-day baseline by at least z standard deviations (default 3), up to 30 rows.  
Access: signed-in user.  
Parameters: `z` (query, number, default 3.0)  

**`GET /api/v1/apm/browser`** — v9.14.0: page loads as the visitors' browsers measured them (Navigation Timing). `loads`, average / p75 / p95 of the whole load, time to first byte, first and largest contentful paint; `phases` - redirects, DNS lookup, connection, waiting for the server, download, building the page, images and late scripts - each with its average and share, and `finding` naming where the time goes; the same broken down `by_browser`, `by_device`, `by_path`, `by_country` and `by_site` (each with server_ms, browser_ms, network_ms), a `series` over time and the 20 `slowest` loads with their phases. `site`, `path`, `browser` and `country` narrow it - the drill-down. Empty lists when no page sent timings yet (see GET /apm/browser/setup).  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24); `site` (query, string); `path` (query, string); `browser` (query, string); `country` (query, string)  

**`GET /api/v1/apm/browser/check`** — v9.15.0: why a site behind the WAF sends no browser times. Walks the chain and answers `steps`, each with `ok` (true, false, or null when it could not be checked), what was found and - when not ok - `fix`: the switch; the gateway nodes that serve the site and whether each runs 9.14.0 or newer (older ones add the script but do not forward the numbers); a real request for `path` through each connected node - is the script tag in the page, does the node answer /__radis/rum.js, does the page's Content-Security-Policy allow it; and what was received from the site in the last 24 hours. `verdict` is the first thing to fix, or says that everything is in place. Admin only. Raises 404 for an unknown site, 400 for a path that does not start with /.  
Access: admin or analyst.  
Parameters: `site_id` (query, integer, required); `path` (query, string, default /)  

**`GET /api/v1/apm/browser/setup`** — v9.14.0: where the browser script runs. `waf_sites`: every site behind the WAF with `enabled` (the gateways add the script to its HTML pages) and the page loads received in 24 h; `sites`: applications not behind the WAF, each with its `snippet` to paste before </head> and its loads in 24 h; `what_is_sent` says what the script sends.  
Access: signed-in user.  

**`POST /api/v1/apm/browser/sites`** — v9.14.0: registers an application that is not behind the WAF and returns its `snippet` - one script tag to paste before </head> of its pages. The key in it identifies the application only (it is visible in the page source); it gives no access to anything. Admin only; audited. Raises 400 for an invalid or already registered name.  
Access: admin or analyst.  
Parameters: body: `name`: string — the application's host name, e.g. erp.example.in  

**`DELETE /api/v1/apm/browser/sites/{sid}`** — v9.14.0: removes an application's snippet key: timings sent with it are no longer accepted. What was received stays until its retention ends. Admin only; audited. Raises 404 for an unknown id.  
Access: admin or analyst.  
Parameters: `sid` (path, integer)  

**`PUT /api/v1/apm/browser/waf-sites/{site_id}`** — v9.14.0: switches the browser script on or off for a site behind the WAF. On: with their next sync (about 10 s) the gateways add one script tag before </head> of the site's HTML pages and answer /__radis/rum.js and /__radis/rum themselves. To find </head> the gateway asks the application for uncompressed pages and compresses them itself. Needs gateway 9.14.0 to forward the timings. Admin only; audited. Raises 404 for an unknown site.  
Access: admin or analyst.  
Parameters: `site_id` (path, integer); body: `enabled`: boolean  

**`GET /api/v1/apm/capacity`** — Returns a linear capacity forecast for each component APM knows about and the p95 latency trend per web server over the last `days` (default 30, 7 to 365).  
Access: signed-in user.  
Parameters: `days` (query, integer, default 30)  

**`GET /api/v1/apm/client-block`** — v9.16.1 - what the "Block this address" box of a request's client IP shows before anything is blocked. Returns {ip, private, blocked, block {ip, reason, created_by, direction, scope, scope_agents, expires_at}, denied_on_sites [{site_id, hostname}], own_machines [{agent_name, host_name}] (enrolled machines that have this address - blocking one of them cuts our own servers off), seen_by {web [{agent_name, server, requests, last_at}] (web servers whose access log has this address as the client), gateway_requests (requests the WAF gateways saw from it)} for the last `hours`, and waf_sites (how many protected sites a deny entry would be written to). Nothing is changed by this call; the block itself is POST /response/block. 400 for a text that is not an IP address.  
Access: signed-in user.  
Parameters: `ip` (query, string, required); `hours` (query, number, default 24)  

**`GET /api/v1/apm/component`** — Returns one component's page (totals, histogram and time series) for the id from /apm/components over the last `hours`. Raises 400 for an unknown component id. v9.16.1: `series` has one point per step for the whole time (`buckets`, `step_seconds`) with `count`, `rps` (requests per second), `errors`, `errors_4xx`, `avg`, `p95` and the host's `cpu` and `mem` (percent of the whole machine, from the agent's capacity samples; null where no sample arrived); `host` = {cpu_avg, cpu_max, mem_avg, mem_max, cpu_count, memory_total_mb, memory_used_mb, last_at, samples, note}. `from` and `to` (ISO times, both or none) select a time - the point of a chart that was clicked: totals, routes and statements are then those of the selection, the charts show 15 points before and after it at one point per minute, and `range` = {selected, from, to, chart_from, chart_to, step_seconds} says so. Routes that differ only by `;jsessionid=...` are one route. Raises 400 when only one of from / to is given, when `to` is not after `from`, or when the selection is longer than `hours`.  
Access: signed-in user.  
Parameters: `id` (query, string, required); `hours` (query, number, default 24) — window in hours; `from` (query, string); `to` (query, string)  

**`GET /api/v1/apm/components`** — Returns the web, app and database component tiles with their series for the last `hours`; agent narrows them to one host.  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24) — window in hours; `agent` (query, string)  

**`POST /api/v1/apm/configure`** — One-click APM setup through the agent (`apm_configure`): action preview returns the configuration file the agent found and the unified diff of what it would change, nothing is written; action apply backs the file up (<file>.guardlynx-<timestamp>.bak), writes the change, runs the component's syntax test (a failed test restores the backup at once) and, only with reload=true, reloads / activates it (nginx, Apache, pg_reload_conf + CREATE EXTENSION, performance_schema consumers, setProfilingLevel). Every apply is recorded in the change log with its backup path (Rollback) and audited; admin only. Raises 504 when the agent does not answer. v9.5.2: component also takes tomcat, wildfly and jboss; `file` is the main configuration file on the agent's machine (Linux, Windows or Unix path) when the agent did not find it itself - the answer then lists `candidates`; a change that spans several files (nginx sites, Apache virtual hosts) returns them in `files`, each with its backup. v9.6.8: component `wls_domain` sets up a whole WebLogic domain with the WebLogic sign-in saved for the agent (`service_name`): every server's HTTP access log gets the extended format with time-taken through the Administration Server's REST API (one edit session, activated; config.xml is not edited by hand, no server is restarted), and Oracle HTTP Server on the same machine gets the Apache change in the copy it runs with and in its master copy. The answer lists `components` (each server and system component with its state), `restart_servers` (the servers WebLogic says must restart) and `needs_admin` when the saved user may not change the configuration: send `admin_user` + `admin_password` (a user in Administrators) with the call - they go to the agent for that call only and are never stored, logged or audited. v9.6.9: a `wls_domain` apply can be done in steps: `servers` (a list of server names) changes only those servers, `ohs` false leaves Oracle HTTP Server alone; what was not ticked is returned in `left` and is offered again at the next preview. Each step is its own entry in the change list with its own Rollback. v9.9.0: component `iis` sets up Microsoft IIS on a Windows agent through IIS's own appcmd.exe: every site (or only `sites`) gets the W3C log format with Time taken - missing fields are added, none removed - after an IIS restore point; `request_id` true also logs the X-Request-ID request header as a custom field (IIS 8.5+). `components` lists each site with its fields and whether it is `ok`. IIS applies the change at once, nothing is restarted; Rollback puts the earlier values back.  
Access: admin.  
Parameters: body: `agent_name`: string; `component`: string; `action?`: string; `service_name?`: string; `file?`: string; `reload?`: boolean; `admin_user?`: string; `admin_password?`: string; `servers?`: string[]; `ohs?`: boolean; `sites?`: string[]; `request_id?`: boolean  

**`GET /api/v1/apm/configure/changes`** — Lists the configuration changes made through one-click setup, newest first: agent, component, file, backup path, diff, notes, status (applied / applied_not_reloaded / applied_restart_required / failed_restored / rolled_back / failed), syntax-test result, who applied it and whether its backup can still be restored.  
Access: signed-in user.  
Parameters: `agent` (query, string); `component` (query, string); `limit` (query, integer, default 100)  

**`POST /api/v1/apm/configure/changes/{change_id}/rollback`** — Restores the backup of one configuration change through the agent (the current file is kept as <file>.guardlynx-<timestamp>.rollback.bak), runs the syntax test and reloads when reload=true; admin only, audited. Raises 404 for an unknown change, 409 when there is no backup to restore and 504 when the agent does not answer. v9.6.8: a `wls_domain` change puts the earlier access-log settings back through the Administration Server (and the Oracle HTTP Server files); `admin_user` + `admin_password` as on POST /apm/configure, never stored.  
Access: admin.  
Parameters: `change_id` (path, integer); body: `reload?`: boolean; `admin_user?`: string; `admin_password?`: string  

**`POST /api/v1/apm/db/kill-session`** — Ends one database session (mode kill: ALTER SYSTEM KILL SESSION … IMMEDIATE / pg_terminate_backend / KILL id / killOp) or cancels its running statement (mode cancel: ALTER SYSTEM CANCEL SQL / pg_cancel_backend / KILL QUERY) through the agent's `db_kill_session` command, with the inspector's own credential. Admin only; every call is audited with the session id and the reason. When the database refuses, `hint` carries the exact GRANT the monitoring user needs. Raises 504 when the agent does not answer.  
Access: admin.  
Parameters: body: `agent_name`: string; `engine`: string; `service_name`: string; `session_id`: string; `mode?`: string; `reason?`: string  

**`GET /api/v1/apm/db/sessions`** — Returns the sessions running right now on one monitored database (fresh from the agent's `apm_live` command when fresh=true, else the stored snapshot of the last 60 s), narrowed to one statement by digest or normalised statement text — what the console lists before "Kill the sessions running this statement". `source` says where the rows came from and `error` why the agent could not answer.  
Access: admin or analyst.  
Parameters: `agent_name` (query, string, required); `service_name` (query, string, required); `digest` (query, string); `statement` (query, string); `fresh` (query, boolean, default True)  

**`GET /api/v1/apm/filters`** — Returns the agents, sites and web servers that have APM data in the last 30 days, for populating the console filters.  
Access: signed-in user.  

**`GET /api/v1/apm/forms`** — Returns Oracle Forms & Reports monitoring per agent for the last `hours`: the latest sample (Forms sessions with CPU / memory per runtime and per user, Reports Server jobs running / queued / failed / finished and engines) and the session / queue series for the chart; `agent` narrows it to one host. Empty `agents` when no agent runs frmweb / rwserver.  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24) — window in hours; `agent` (query, string)  

**`GET /api/v1/apm/geo`** — v9.14.0: requests by the visitor's country, from the WAF gateways' request timings: per country `requests`, `visitors` (addresses), `avg_ms` and `p95_ms`, `band` (fast | slow | very_slow - the map colour), `breaks` and `break_pct` (requests that ended because the connection broke: 499 and 408) with `break_high` when a country's share stands out, `errors_5xx`, and where the browser script runs `page_loads`, `page_avg_ms` and `browser_network_ms` (DNS + connecting, measured by the browser). `findings` names the countries with a high share of network breaks or slow answers; `legend` holds the thresholds; `empty_why` says why there is nothing.  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24); `site_id` (query, integer); `host` (query, string)  

**`GET /api/v1/apm/overview`** — Returns the APM overview for the last `hours`: KPIs with the previous window for comparison, where-the-time-goes tiers (edge, web, app, database), p95 by tier over time, gateway counts, sources and hints; agent and site narrow the data. `region` (g:<group> or c:<country>) computes KPIs, tiers and the trend for the clients of that region only — weighted estimates from the request samples (or the WAF gateway's records when there are no samples); `region` in the answer says which.  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24) — window in hours; `agent` (query, string); `site` (query, string); `region` (query, string) — client region: g:<group> (india, asia, europe, north_america, south_america, africa, oceania, antarctica, internal, unknown) or c:<ISO country>  

**`POST /api/v1/apm/plan`** — Returns the execution plan of a database statement: a plan cached within 24 h is reused unless refresh=true, otherwise the agent runs it via the apm_explain MQTT command and the result is stored. Every call is audited. Raises 400 without digest or statement and 504 when the agent does not answer.  
Access: admin or analyst.  
Parameters: body: `agent_name`: string; `engine`: string; `service_name`: string; `digest?`: string; `statement?`: string; `db_name?`: string; `child_number?`: integer; `ns?`: string; `refresh?`: boolean  

**`GET /api/v1/apm/profiling/agents`** — Lists the agents for the profiling page: name, host, OS, online, agent version, `too_old` (older than 9.6.2: cannot profile, update it first) and how many applications it profiles all the time. Also returns the languages and the limits of a session.  
Access: signed-in user.  

**`GET /api/v1/apm/profiling/always`** — The applications profiled all the time, with their state: ok (slices arrive), waiting (no slice yet), error (with the agent's reason and hint: process not running, profiler missing …), offline (the agent did not answer the last pull) or off. Optional agent filter.  
Access: signed-in user.  
Parameters: `agent` (query, string)  

**`PUT /api/v1/apm/profiling/always`** — Switches always-on profiling of one application on or off (admin). While it is on, the agent profiles the application for `slice_s` seconds every `every_s` seconds (default 10 s per minute) at a low rate and the server stores the result with each pull; the agent keeps no setting of its own, so removing the entry (or the server going away) stops it. The agent is told at once. Raises 400 for a bad key or a slice longer than 80 % of the interval, 404 for an unknown agent, 409 when the agent is older than 9.6.2 or already has 12 always-on applications. Audited.  
Access: admin.  
Parameters: body: `agent_name`: string; `key`: string — <language>:<application> as returned by /apm/profiling/targets; `enabled?`: boolean; `hz?`: integer — samples per second; empty = the agent's low-overhead default; `every_s?`: integer — one slice every this many seconds; `slice_s?`: integer — length of each slice in seconds  

**`DELETE /api/v1/apm/profiling/always/{tid}`** — Removes an always-on entry (admin) and tells the agent to stop; the profiles stored so far stay until their retention ends. Raises 404 when the entry does not exist. Audited.  
Access: admin.  
Parameters: `tid` (path, integer)  

**`GET /api/v1/apm/profiling/applications`** — Applications that have stored profiles in the last `days` days (agent, key, language, label, number of slices, first and last profile, samples), newest first — the list a flame graph can be opened from without asking an agent.  
Access: signed-in user.  
Parameters: `days` (query, integer, default 14)  

**`GET /api/v1/apm/profiling/flame`** — The profile of a session (`session_id`) or of one application over a time range (`agent` + `key` with `hours` or `since` / `until`, default the last hour; `kind` narrows to always-on or on-demand slices). Returns `tree` — the flame graph as nested {name, value, self, children}, values in milliseconds of thread time, children heaviest first, folded to at most `max_nodes` nodes — `top`, the 100 heaviest functions with self and total time and their share, `timeline` (thread time and busy threads per slice or bucket), and the totals: samples, thread_ms, profiled_seconds, busy (threads working on average), the profilers used, the agent's notes, `truncated` when a slice was cut at the agent. Raises 400 without session_id or agent + key, or for a bad date; 404 for an unknown session.  
Access: signed-in user.  
Parameters: `session_id` (query, string); `agent` (query, string); `key` (query, string); `hours` (query, number); `since` (query, string); `until` (query, string); `kind` (query, string); `max_nodes` (query, integer, default 2500)  

**`GET /api/v1/apm/profiling/sessions`** — On-demand sessions, newest first: application, length, state (starting, running, done, failed, cancelled, lost), progress, samples, who asked. Optional agent and key filters.  
Access: signed-in user.  
Parameters: `agent` (query, string); `key` (query, string); `limit` (query, integer, default 50)  

**`POST /api/v1/apm/profiling/sessions`** — Starts an on-demand profile of one application for `duration_s` seconds (10 s to 1 h, admin). The agent takes it in slices of up to 30 s, so progress and a partial flame graph are available while it runs. The answer is the session; when the agent refused (profiler missing, process gone, already profiling) its state is failed with `error` and `hint`. Raises 400 for a bad key, 404 for an unknown agent, 409 when the agent is older than 9.6.2 or the application is already being profiled. Audited.  
Access: admin.  
Parameters: body: `agent_name`: string; `key`: string; `duration_s?`: integer; `hz?`: integer — samples per second; empty = the profiler's default  

**`DELETE /api/v1/apm/profiling/sessions/{sid}`** — Deletes a finished session and its stored profile (admin). Raises 404 when it does not exist and 409 while it is still running (cancel it first). Audited.  
Access: admin.  
Parameters: `sid` (path, string)  

**`GET /api/v1/apm/profiling/sessions/{sid}`** — One session with its state, progress, samples, the profiler used, the processes and the agent's notes. Raises 404 when it does not exist.  
Access: signed-in user.  
Parameters: `sid` (path, string)  

**`POST /api/v1/apm/profiling/sessions/{sid}/cancel`** — Stops a running session (admin); the slices taken until then are kept and its flame graph stays available. A finished session is returned as it is. Raises 404 when it does not exist. Audited.  
Access: admin.  
Parameters: `sid` (path, string)  

**`GET /api/v1/apm/profiling/targets`** — Asks the agent which applications it can profile right now (`apm_profile_targets`): one row per application = language + label (the jar or main class, the script, the php-fpm pool, the .NET assembly) with its processes, user, CPU and memory, whether it runs in a container, and the profiler the agent would use — `tool.ready` false comes with `tool.hint`, the exact command that installs it (py-spy for Python, the JDK's jcmd for Java, phpspy for PHP; Node.js and .NET need nothing). Each row carries its always-on setting and a running session, if any; applications that are configured but not running are listed too (`running` false). Raises 404 for an unknown agent, 409 when the agent is older than 9.6.2, 504 when it does not answer.  
Access: signed-in user.  
Parameters: `agent` (query, string, required)  

**`GET /api/v1/apm/regions`** — Returns response time per client region for the last `hours`: for each region group (India, Asia excl. India, Europe, North America, South America, Africa, Oceania, Internal, Unknown) and each country, the estimated requests, share, average, p50, p95, Apdex and 5xx rate. Client countries come from the WAF gateway, else the server-side geo lookup (MaxMind GEOIP_DB_PATH or the online lookup, cached in apm_ip_geo); private addresses are Internal, addresses not resolved yet are Unknown (`unresolved_ips`).  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24) — window in hours; `agent` (query, string); `site` (query, string)  

**`GET /api/v1/apm/request`** — Returns one request joined across WAF gateway, web server, app and database hops by its key (rid:, web:, gw: or live:), with `hops` (per hop: measured / reached but not timed / not on the path, the reason and the setup-guide anchor), the app server's own time when its access log recorded the request (app.measured_ms) and the web server's health-record service name for the engine page (web.engine_service). Raises 404 when the request is no longer in the retained samples. v9.10.0: `db.session_sql` = the statements of the database session(s) that served the request {match: ecid | client | time | none, note, sessions: [{session_id, user_name, program, module, client_addr, client_pid, statements: [{at, offset_ms, digest, statement, mean_ms}]}]} - `match` says how surely they are this request's; `db.statements` leaves out the database's own and monitoring statements (`statements_internal` counts them); `trace` = the hops on one time axis (`spans`: key, label, start_ms, ms) with the statements (`sql`); `advice` = [{area, title, why, do: [...]}], what this request's numbers point to.  
Access: signed-in user.  
Parameters: `key` (query, string, required)  

**`GET /api/v1/apm/requests`** — Lists the request flow for the last `hours` (default 1) with totals, distinct IPs and client summaries; mode selects all, live or completed requests, and ip, q, status, stage, web, site, agent and region (g:<group> / c:<country>) filter them, with order recent or slowest. Each request carries its client country / region and `hops`: per hop (net, waf, web, app, db) whether it was measured, reached but not timed, or not on the path — with the reason and the setup-guide anchor that fixes it. `from` / `to` (ISO times, v9.8.0) narrow the list to one time range - the console sends them when a point of a chart is clicked; `order=slowest&limit=10` is the top 10 slowest requests.  
Access: signed-in user.  
Parameters: `hours` (query, number, default 1); `mode` (query, string, default all); `ip` (query, string); `q` (query, string); `status` (query, string); `stage` (query, string); `web` (query, string); `site` (query, string); `agent` (query, string); `limit` (query, integer, default 200); `order` (query, string, default recent); `region` (query, string) — client region: g:<group> (india, asia, europe, north_america, south_america, africa, oceania, antarctica, internal, unknown) or c:<ISO country>; `from` (query, string) — ISO time: requests finished at or after it; `to` (query, string) — ISO time: requests finished before it  

**`GET /api/v1/apm/requests/{request_id}/evidence`** — Log lines behind each hop of one request + a reason derived only from the data. `request_id` may also be a request key (rid:/web:/gw:/live:) for requests without an id.  
Access: signed-in user.  
Parameters: `request_id` (path, string); `component` (query, string)  

**`GET /api/v1/apm/service-map`** — Returns the service map (nodes and edges for gateways, web servers, app servers and databases with health, rps, p95 and error rate) derived from traffic observed in the last `hours`.  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24) — window in hours  

**`GET /api/v1/apm/setup`** — Returns the APM setup guide: every component an agent reported (web logs, app servers, databases, WAF gateways) with what it records now (log path, log format, the configuration file and block holding the access_log, which timing / request-id fields are present or missing, OS and version), a state (green / amber / red / grey), and the exact changes for its OS family — what to add, where, how to validate and reload, and how to confirm; plus reference guides for every supported component on Oracle Linux / RHEL, Debian / Ubuntu and Windows. `agent` narrows the detected components to one host.  
Access: signed-in user.  
Parameters: `agent` (query, string)  

**`GET /api/v1/apm/slos`** — Lists every SLO with its current status (compliance, error budget) or state disabled when it is switched off.  
Access: signed-in user.  

**`POST /api/v1/apm/slos`** — Creates an SLO and returns its computed status; writes an audit entry. Raises 400 when a latency SLO lacks threshold_ms or a database SLO lacks service_name.  
Access: admin or analyst.  
Parameters: body: `name`: string; `kind`: string; `site?`: string; `path_pattern?`: string; `agent_name?`: string; `service_name?`: string; `threshold_ms?`: number; `target_pct?`: number; `window_days?`: integer; `enabled?`: boolean  

**`DELETE /api/v1/apm/slos/{sid}`** — Deletes an SLO and writes an audit entry. Raises 404 when the SLO is unknown.  
Access: admin or analyst.  
Parameters: `sid` (path, integer)  

**`PUT /api/v1/apm/slos/{sid}`** — Replaces every field of an SLO from the body and returns its computed status; writes an audit entry. Raises 404 when the SLO is unknown and 400 on an invalid definition.  
Access: admin or analyst.  
Parameters: `sid` (path, integer); body: `name`: string; `kind`: string; `site?`: string; `path_pattern?`: string; `agent_name?`: string; `service_name?`: string; `threshold_ms?`: number; `target_pct?`: number; `window_days?`: integer; `enabled?`: boolean  

**`GET /api/v1/apm/slow-queries`** — Returns the top database statements by total time grouped per agent, engine and service for the last `hours`, plus the database sources; agent, engine and service_name filter the groups and limit caps statements per service.  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24) — window in hours; `agent` (query, string); `engine` (query, string); `service_name` (query, string); `limit` (query, integer, default 15)  

**`GET /api/v1/apm/sources`** — Lists what each APM collector can see (kind, engine, status, hint) and what to enable; agent narrows it to one host.  
Access: signed-in user.  
Parameters: `agent` (query, string)  

**`GET /api/v1/apm/sql`** — v9.11.0: one statement of one monitored database, in full - the drill-down behind a statement in a request's trace. `totals`: executions, elapsed_ms, mean_ms per execution, the highest interval mean, rows and (Oracle) buffer_gets / disk_reads over `hours`; `series`: the same per collection interval; `sessions`: which database sessions ran it (program, module, client machine and process, first / last time, how often the agent saw it); `modules`: the same grouped by module and program (Oracle Forms: the form); `running`: sessions executing it in the last 90 seconds with wait event and blocker; `findings` of the collector; `plan_hash`. The execution plan and Kill are the existing POST /apm/plan and /db/kill calls. `found` is false when nothing is stored for this digest in the window.  
Access: signed-in user.  
Parameters: `agent` (query, string, required); `service` (query, string, required); `digest` (query, string, required); `hours` (query, integer, default 24)  

**`GET /api/v1/apm/transactions`** — Returns every business transaction with its traffic statistics for the last `hours`, plus up to eight discovered routes that cost the most time and no transaction covers yet.  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24) — window in hours  

**`POST /api/v1/apm/transactions`** — Creates a business transaction (name, route pattern, optional site and method) and writes an audit entry. Raises 409 when a transaction with that name exists.  
Access: admin or analyst.  
Parameters: body: `name`: string; `pattern`: string; `site?`: string; `method?`: string  

**`DELETE /api/v1/apm/transactions/{tid}`** — Deletes a business transaction and writes an audit entry. Raises 404 when the transaction is unknown.  
Access: admin or analyst.  
Parameters: `tid` (path, integer)  

**`GET /api/v1/apm/weblogic`** — v9.7.0: the WebLogic dashboard of one agent for the last `hours`. Returns `agents` (every agent that runs WebLogic; `agent` picks one, the first otherwise) and for it: `health` (latest reading of each WebLogic sign-in: state, version, heap, threads incl. hogging / stuck, JDBC data sources, deployments, findings) with `health_series`; `requests` from WebLogic's own access logs (`total`, per `servers`, `series`, the `routes` that took most time, the latest slow / failed `samples`); `logs` (state of every access log with what to do when it has no request time, and the Error / Critical / STUCK lines of the WebLogic server logs with counts per message code). `hint` says in words why a part is empty. Read-only.  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24) — window in hours; `agent` (query, string)  

**`POST /api/v1/apm/weblogic/alerts/check-now`** — v9.14.0: runs the WebLogic rules, built-in and custom, now and answers how many new alerts were raised (`raised`; an alert already open for the same machine in its window is not raised again). The same check runs by itself whenever WebLogic data of an agent arrives. Admin only.  
Access: admin.  

**`POST /api/v1/apm/weblogic/control`** — v9.8.0: start, stop (graceful), force_stop or restart one server of a WebLogic domain through its Administration Server (REST serverLifeCycleRuntimes, the calls the Administration Console makes; start needs Node Manager on the server's machine). The agent answers at once with the `job`; follow it with GET /apm/weblogic/servers. restart = stop, wait for SHUTDOWN, start, wait for RUNNING. The Administration Server itself is refused (`refused: admin_server`), as is a second action on a server that still has one running (`refused: busy`). When the saved WebLogic user may not control servers the job fails with `needs_admin`: send `admin_user` + `admin_password` (group Operators or Administrators) with the call - they are used for this action only and are never stored, logged or audited. Admin only; audited with server, action and outcome. v9.11.0: `kind: "component"` controls a system component of the domain - Oracle HTTP Server (start, stop, restart; `components` in GET /apm/weblogic/servers lists them with their state). stop, force_stop and restart need `acknowledged: true` (the console's tick box "I understand that users are disconnected"), 400 without it; the acknowledgement is recorded in the audit entry.  
Access: admin.  
Parameters: body: `agent_name`: string; `server`: string; `action`: string; `kind?`: string; `acknowledged?`: boolean; `service_name?`: string; `admin_user?`: string; `admin_password?`: string  

**`GET /api/v1/apm/weblogic/custom-alerts`** — v9.14.0: the WebLogic alerts a person defined, each with its `sentence` (what raises it), its rule id WLS-CUSTOM-<id> and when it was last raised; `kinds` describes the four kinds (log_text, slow_request, http_errors, heap) with their unit; `immediate` tells how soon alerts are checked: the WebLogic rules, built-in and custom, run the moment an agent's WebLogic data arrives (at most every `gap_s` seconds) and again with every sweep.  
Access: admin or analyst.  

**`POST /api/v1/apm/weblogic/custom-alerts`** — v9.14.0: creates a WebLogic alert. kind log_text needs `match` (text or a BEA code, 3 characters or more) and raises at `threshold` lines; slow_request raises when `min_count` requests took `threshold` ms or longer (`match` = part of the path, optional); http_errors at `threshold` answers with 5xx; heap at `threshold` percent. `window_minutes` 1-1440, `severity` 1-5, `note` = what to do (put into the alert). Admin only; audited. Raises 400 with the reason for an invalid field.  
Access: admin.  
Parameters: body: `name`: string; `kind`: string — log_text | slow_request | http_errors | heap; `enabled?`: boolean; `agent_name?`: string — one WebLogic machine; absent = every one; `match?`: string; `threshold?`: number; `min_count?`: integer; `window_minutes?`: integer; `severity?`: integer; `note?`: string  

**`DELETE /api/v1/apm/weblogic/custom-alerts/{aid}`** — v9.14.0: deletes a WebLogic alert. Alerts it already raised stay in the SOC feed. Admin only; audited. Raises 404 for an unknown alert.  
Access: admin.  
Parameters: `aid` (path, integer)  

**`PUT /api/v1/apm/weblogic/custom-alerts/{aid}`** — v9.14.0: changes a WebLogic alert (same fields and checks as creating one; `enabled: false` switches it off without deleting it). Admin only; audited. Raises 404 for an unknown alert, 400 for an invalid field.  
Access: admin.  
Parameters: `aid` (path, integer); body: `name`: string; `kind`: string — log_text | slow_request | http_errors | heap; `enabled?`: boolean; `agent_name?`: string — one WebLogic machine; absent = every one; `match?`: string; `threshold?`: number; `min_count?`: integer; `window_minutes?`: integer; `severity?`: integer; `note?`: string  

**`GET /api/v1/apm/weblogic/databases`** — v9.12.0: the monitored databases (agent_name, service_name, engine) with data in the last 48 hours - the choice offered under a stuck thread that waits for the database, before "Show the sessions running now" (GET /apm/db/sessions) and Kill session (POST /apm/db/kill-session).  
Access: admin or analyst.  

**`POST /api/v1/apm/weblogic/explain`** — v9.8.0: what an error text means. Give any text from WebLogic, Oracle Forms / Reports or the database driver (a log entry, a stack trace, a failed start); the answer is `exact` (the innermost "Caused by" or the "Reason" of the entry) and `explanations`: the known BEA- / ORA- / FRM- / REP- codes and Java errors found in it, each with title, cause and the steps that usually solve it. Empty `explanations` when nothing in the text is in the catalogue. Nothing is stored.  
Access: signed-in user.  
Parameters: body: `text`: string  

**`GET /api/v1/apm/weblogic/report`** — v9.12.0: the WebLogic operations report for a period, now (the report the scheduler mails): per WebLogic machine `status` (Healthy | Needs attention | Critical) and `score` (0-100) with `score_why`, `availability` {pct, target_pct, met, services: [{service_name, pct, outages, restarts, readings}]}, `capacity` {heap_avg, heap_max, threads_max, ds_waiting_max}, `trend` (requests, failed, average per day - per hour up to 48 h), `busiest`, `recommendations` [{title, why, do}], `operations` (who started / stopped / restarted / dumped what, from the audit log), and the 9.11.0 parts: attention, servers, requests, slowest, codes, alerts. `summary` holds the overall status and the figures across machines. `format=pdf` returns the PDF file instead. `agent` narrows to one machine; `hours` 1-744.  
Access: admin or analyst.  
Parameters: `agent` (query, string); `hours` (query, integer, default 24); `format` (query, string, default json)  

**`GET /api/v1/apm/weblogic/requests-export`** — v9.14.0: the WebLogic requests of one machine in the period as a CSV file (newest first, up to 50,000): time (UTC), server, client address (the visitor's, taken from the web server's log when WebLogic logged the web server - column client_logged_by_weblogic keeps what WebLogic wrote), method, path, status, milliseconds, bytes, request id, why the line was kept (slow | error | sampled) and its sampling weight. These are the lines the agent shipped: every slow or failed request, and a sample of the others.  
Access: admin or analyst.  
Parameters: `agent` (query, string, required); `hours` (query, number, default 24)  

**`GET /api/v1/apm/weblogic/servers`** — v9.8.0: the servers of the WebLogic domain as its Administration Server reports them now, asked through the agent (`wls_control`, action status) with the WebLogic sign-in saved for it (`service_name`; the only one when left out). `servers`: name, state (RUNNING, SHUTDOWN, STARTING, FAILED_NOT_RESTARTABLE ...), health, machine, port, `admin` for the Administration Server, `restart_required`, and `can` - the actions offered for it now. `jobs`: the start / stop / restart actions of this agent session, newest first, each with its steps; a failed one carries `error`, `task_error` (WebLogic's own text), `lines` (the error lines the agent read in the server's output and Node Manager's log) and `diagnosis` {exact, explanations: [{code, title, cause, fix}]}. When the Administration Server cannot be asked, `success` is false with `error`, `hint` and a `diagnosis`. Raises 504 when the agent does not answer.  
Access: signed-in user.  
Parameters: `agent` (query, string, required); `service_name` (query, string)  

**`POST /api/v1/apm/weblogic/thread-dump`** — v9.11.0: takes a JVM thread dump of one running WebLogic server (JVMRuntime.threadStackDump through the Administration Server - the dump of the Administration Console's "Dump Thread Stacks") and reads it. `analysis`: `threads`, `by_state`, `by_pool`, `stuck` / `hogging` / `blocked` threads (each with `waits_on` database | network | lock | file | running | idle, `what` = the frame that shows it, `app_frame` = the first frame of the application's own code, and its stack), `locks` (which thread holds a lock others wait for), `hot_spots` (threads grouped by the same top frames), `deadlock`, and `findings` [{title, why, do}]. `text` is a plain summary to send on; `raw: true` adds the dump itself as `dump`. Taking a dump does not stop the server, but it pauses its threads for a moment. Admin only; audited (no dump text in the audit). v9.12.0: `groups` - every working thread grouped by the request it works on (`label` e.g. "POST /forms/lservlet", `by` request | code when WebLogic names no request, `count`, `stuck`, `hogging`, `waits_on`, `longest_s`, `threads` with stack, `running_s`, `user`, and `end` = what can really be done to free them). The request comes from ThreadPoolRuntime.executeThreads or the stuck-thread log record; `requests_known` is false when WebLogic gave neither. `threads: [names]` takes a new dump and narrows the whole answer - analysis, groups, text and the raw `dump` - to those threads (`scope` {asked, found, of}).  
Access: admin.  
Parameters: body: `agent_name`: string; `server`: string; `service_name?`: string; `raw?`: boolean; `threads?`: string[]; `admin_user?`: string; `admin_password?`: string  

**`POST /api/v1/apm/weblogic/thread-logs`** — v9.12.0: the complete server-log records of the given `threads` of one WebLogic server - every record that names one of them, whole, with its stack trace - read by the agent from <domain>/servers/<server>/logs/<server>.log (the current and the previous file) and <server>.out. Without `threads`: WebLogic's own stuck-thread records (BEA-000337 "has been busy for ... seconds working on the request ...", BEA-000339). `text` is the content to download, `count` the records in it, `files` what was read, `truncated` when only the newest fit (800 KB), `note` when the agent found no log of that server on its machine. Admin only; audited (no log text in the audit).  
Access: admin.  
Parameters: body: `agent_name`: string; `server`: string; `service_name?`: string; `raw?`: boolean; `threads?`: string[]; `admin_user?`: string; `admin_password?`: string  

**`GET /api/v1/apm/workflow`** — Returns the process workflow of one agent's application. Live (no `at`): the agent answers `apm_workflow` (listener processes of the scope, their children, their connections with same-host peers resolved through the 4-tuple, the client sessions of databases its DB inspector monitors) within 10 s; the agents at the other end of its connections and the agents whose inspector watches a database it reaches are then asked in parallel (10 s each) and joined: process / host / database / DB session nodes and edges with protocol, port, connection count, client ports, latency p95 from the APM hops when present and the DB sessions behind each connection. An agent that does not answer leaves the graph partial (`partial`, `sources`). With `at`: the snapshot recorded at or before that time (`snapshot.taken_at`, `missing` when there is none). Agents outside the caller's scope are shown as addresses only. 400 for a bad scope / time, 404 for an unknown agent.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `scope` (query, string) — '' (every application listener), ports:<p,...>, names:<n,...> or pids:<pid,...>; `at` (query, string) — ISO time: the recorded snapshot at or before it  

**`POST /api/v1/apm/workflow/db-kill`** — Cancels the running statement of (mode cancel: ALTER SYSTEM CANCEL SQL / pg_cancel_backend / KILL QUERY) or ends (mode kill: ALTER SYSTEM KILL SESSION … IMMEDIATE / pg_terminate_backend / KILL / killOp) one or more database sessions — a session node, or every session behind one connection of the workflow (at most 50) — through the inspector agent's `db_kill_session` with its own credential. Each session is audited (apm.workflow.db_kill / db_cancel); when the database refuses, `hint` carries the exact GRANT the monitoring user needs. Admin with write on APM and on DB health (dashboard). Raises 504 when the agent does not answer the first session.  
Access: admin.  
Parameters: body: `agent_name`: string — the agent whose DB inspector holds the credential; `engine`: string; `service_name`: string; `session_ids`: string[]; `mode?`: string; `reason?`: string; `edge?`: string — the connection the sessions are behind (for the audit)  

**`GET /api/v1/apm/workflow/diff`** — Compares the workflow at `from` (the snapshot at or before it) with `to` (a snapshot time, or `now` = the live graph): processes that appeared / disappeared (a restarted process is both, its pid and start time differ), connections that appeared / disappeared and connection counts that changed (compared by process name and endpoint, not pid). 404 when no snapshot exists at or before `from` (or `to`).  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `scope` (query, string) — '' (every application listener), ports:<p,...>, names:<n,...> or pids:<pid,...>; `from` (query, string, required); `to` (query, string, default now)  

**`POST /api/v1/apm/workflow/kill-process`** — Kills one process node of the workflow through the agent's `kill_process` with its safety rules: with `create_time` the agent refuses when the pid now belongs to another process, it never kills itself, PID 0 / 1 / 4 or a system-critical program (reported under `refused`), Windows TerminateProcess / Linux SIGTERM then SIGKILL after 3 s, `tree` takes the children too. `block_after` also creates a software block on this agent so the program cannot start again (needs write on Blocking). Recorded in response_actions like a console kill and audited as apm.workflow.kill. Analyst / admin with write on APM. 404 for an unknown agent; an offline agent gives result `offline` (HTTP 200, recorded).  
Access: admin or analyst.  
Parameters: body: `agent_name`: string; `pid`: integer; `create_time?`: number — the start time the graph showed: refused when the pid was reused; `process_name?`: string; `tree?`: boolean; `block_after?`: boolean — also block the program (software block on this agent); `reason?`: string; `scope?`: string  

**`PUT /api/v1/apm/workflow/settings`** — Turns "record workflow" on or off for one target (agent + scope; default off): while on, the server stores the joined graph every 5 minutes in apm_workflow_snapshots (each snapshot capped at APM_WORKFLOW_SNAPSHOT_MAX_KB, kept APM_WORKFLOW_RETENTION_DAYS days, the table capped at APM_WORKFLOW_MAX_MB) so the clock (`at`) and the diff can show how it looked at an incident time. Analyst / admin with write on APM; audited. 400 for a bad scope, 404 for an unknown agent.  
Access: admin or analyst.  
Parameters: body: `agent_name`: string; `scope?`: string; `record`: boolean; `label?`: string  

**`GET /api/v1/apm/workflow/snapshots`** — Lists the recorded snapshots of one workflow target (time, partial, counts, size) over the `hours` before `until` (default now), newest first, at most 2000 — the ticks of the clock.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `scope` (query, string) — '' (every application listener), ports:<p,...>, names:<n,...> or pids:<pid,...>; `hours` (query, number, default 24); `until` (query, string)  

**`GET /api/v1/apm/workflow/targets`** — Lists the agents the caller may see (name, host, OS, status, last seen, agent version) with the process-workflow targets recorded for each (scope, record on / off, last snapshot, last error), for the agent and service pickers of APM → Process workflow.  
Access: signed-in user.  

### Database replication

**`GET /api/v1/db/replication/candidates`** — Lists every monitored database instance that reported a replication role in the last 7 days (agent, service, engine, role, health, lag, peers) — what the Add DR pair form offers.  
Access: signed-in user.  

**`GET /api/v1/db/replication/instance`** — Returns the latest replication sample of one instance (role, health, lag, gap, errors, peers, mode), the DR pairs it belongs to with their state, and its role changes in the last `hours` — the Replication view of the DbHealth page.  
Access: signed-in user.  
Parameters: `agent_name` (query, string, required); `service_name` (query, string, required); `hours` (query, number, default 24)  

**`GET /api/v1/db/replication/pairs`** — Lists every DR pair with its current state: the latest replication sample of the primary and the standby (role, health, apply / transport lag, gap, apply and transport state, errors), which instance is primary now, the role changes seen in the last 30 days, the last switchover status, and a verdict (ok / warn / crit / unknown / disabled) with its reasons against the pair's lag thresholds. `engine` narrows the list.  
Access: signed-in user.  
Parameters: `engine` (query, string)  

**`POST /api/v1/db/replication/pairs`** — Creates a DR pair (two monitored instances of the same engine with lag thresholds in seconds) and returns its state; audited. Raises 400 when both sides are the same instance or lag_crit_s < lag_warn_s, 409 when the name exists.  
Access: admin or analyst.  
Parameters: body: `name`: string; `engine`: string; `primary_agent`: string; `primary_service`: string; `standby_agent`: string; `standby_service`: string; `lag_warn_s?`: number; `lag_crit_s?`: number; `enabled?`: boolean; `notes?`: string  

**`DELETE /api/v1/db/replication/pairs/{pid}`** — Deletes a DR pair (its samples stay, they belong to the instances); audited. Raises 404.  
Access: admin or analyst.  
Parameters: `pid` (path, integer)  

**`PUT /api/v1/db/replication/pairs/{pid}`** — Replaces every field of a DR pair and returns its state; audited. Raises 404 for an unknown pair and 400 for an invalid definition.  
Access: admin or analyst.  
Parameters: `pid` (path, integer); body: `name`: string; `engine`: string; `primary_agent`: string; `primary_service`: string; `standby_agent`: string; `standby_service`: string; `lag_warn_s?`: number; `lag_crit_s?`: number; `enabled?`: boolean; `notes?`: string  

**`GET /api/v1/db/replication/pairs/{pid}/history`** — Returns the apply / transport lag, lag bytes, health, role and gap flag of both sides of a DR pair over the last `hours` in 5-minute buckets (the Replication page's chart). Raises 404 for an unknown pair.  
Access: signed-in user.  
Parameters: `pid` (path, integer); `hours` (query, number, default 24)  

**`GET /api/v1/db/replication/summary`** — Returns the number of DR pairs per state (ok / warn / crit / unknown / disabled) and the worst state — the badge on the Agents overview.  
Access: signed-in user.  

### APM browser timing (pages)

**`GET /api/v1/apm-rum/collect`** — One page load's times from a browser (no sign-in). Always answers with an empty image; the times are stored when the key is known, the numbers are valid and the sender stays under 120 a minute. Nothing but the times, the page path, the sender's address and its User-Agent is read.  
Access: signed-in user.  
Parameters: `k` (query, string, required)  

**`GET /api/v1/apm-rum/rum.js`** — The page script of an application with the snippet (no sign-in: browsers load it). An unknown or removed key gets an empty script, so a page never breaks.  
Access: signed-in user.  
Parameters: `k` (query, string, required)  

### Administration

**`GET /api/v1/admin/sample-data`** — Lists, per category, the demo rows that earlier versions' seeders left in this database (sample firewalls and their events, sample network devices, the two demo agents with all their component rows, sample compliance assets/deviations/schedules) and the demo WAF sites, which are reported only. Matches exact seeder identifiers, never patterns that could catch real data. Changes nothing.  
Access: signed-in user.  

**`POST /api/v1/admin/sample-data/purge`** — Deletes the demo rows of the chosen categories (super admin only) in one transaction and writes an audit entry with what was removed. The demo WAF sites are never removed here (delete them in WAF → Sites). 400 for an unknown category.  
Access: signed-in user.  
Parameters: body: `categories`: string[] — syslog | netmon | agents | compliance  

### Integrations

**`GET /api/v1/integrations/summary`** — Returns every integration the product has with its live state, for Administration → Integrations.  
Access: signed-in user.  

### VAPT

**`GET /api/v1/vapt/branding`** — Returns the company name and whether a logo is uploaded for VAPT reports (default company name 'allatone', no logo — the name is then drawn as a wordmark), with who changed it last and when.  
Access: signed-in user.  

**`PUT /api/v1/vapt/branding`** — Saves the report branding (admin only): the company name and, optionally, the logo as a PNG data URL (≤ 1 MB, 16–4000 px; the console converts SVG uploads to PNG). logo "" removes the logo (reports fall back to the wordmark), null keeps the current one. Raises 422 for an invalid image, 413 when too large and 415 for non-PNG data. Audited as vapt.branding.update.  
Access: admin.  
Parameters: body: `company_name`: string; `logo?`: string  

**`GET /api/v1/vapt/branding/logo`** — Returns the uploaded report logo as image/png. Raises 404 when no logo is uploaded.  
Access: signed-in user.  

**`GET /api/v1/vapt/overview`** — Returns every VAPT target with its current authorisation state (method, still valid or why not) and the risk score / severity counts of its last completed scan, the scans queued or running now, the configured limits (requests per second, per scan, duration cap, cooldown), the report branding state and what the caller may do (scan: analyst/admin; admin: authorisations, branding, deletes). Scans left running by a previous API process are marked interrupted first.  
Access: signed-in user.  

**`GET /api/v1/vapt/scans`** — Returns scan history newest first (all targets, or one with target_id): status, progress, risk score and rating, severity counts, who started it and when. Scans left running by a previous API process are marked interrupted first.  
Access: signed-in user.  
Parameters: `target_id` (query, integer); `limit` (query, integer, default 100)  

**`POST /api/v1/vapt/scans`** — Starts a background scan of an authorised target (analyst or admin) and returns it at once with status queued; poll GET /vapt/scans/{id} for progress. The authorisation is re-checked (WAF match still present, token/DNS proof not older than VAPT_VERIFY_TTL_DAYS, written authorisation not expired) and the hostname is resolved: loopback/link-local addresses are refused and private addresses need the waf or written method. One scan per target at a time (409) and VAPT_SCAN_COOLDOWN_SECONDS between scans of the same target (429). Requests are capped at VAPT_MAX_RPS per second and VAPT_MAX_REQUESTS per scan; duration at VAPT_MAX_SCAN_SECONDS. port_scan adds a connect-only check of 20 common TCP ports. The authorisation snapshot is stored with the scan and a vapt.scan.start audit entry records who scanned what.  
Access: admin or analyst.  
Parameters: body: `target_id`: integer; `port_scan?`: boolean; `max_duration_s?`: integer  

**`GET /api/v1/vapt/scans/{scan_id}`** — Returns one scan — status, progress percentage and current step, live request count while running, authorisation snapshot, resolved addresses, technical summary — with its findings sorted by severity (each with OWASP category, evidence, impact, remediation snippets, references and new/unchanged versus the previous scan) and, once finished, one record per check ('test page'): what it tests, result, targets probed, the captured requests/responses (secrets redacted) and the ids of its screenshots (GET /vapt/screenshots/{id}). Raises 404 for an unknown scan.  
Access: signed-in user.  
Parameters: `scan_id` (path, integer)  

**`POST /api/v1/vapt/scans/{scan_id}/cancel`** — Stops a queued or running scan (analyst or admin); findings collected so far are kept and the scan is marked cancelled (partial). Raises 404 for an unknown scan and 409 when it is not running. Audited as vapt.scan.cancel.  
Access: admin or analyst.  
Parameters: `scan_id` (path, integer)  

**`GET /api/v1/vapt/scans/{scan_id}/compare`** — Compares two scans of the same target by stable finding keys: new (in this scan only), fixed (in the other scan only) and unchanged, with severity counts of both. `with` defaults to the scan's previous completed scan. Raises 404 when there is nothing to compare and 422 for scans of different targets.  
Access: signed-in user.  
Parameters: `scan_id` (path, integer); `with` (query, integer)  

**`GET /api/v1/vapt/scans/{scan_id}/report`** — Returns the report document of a finished scan — company branding, target, scope and authorisation, executive summary with risk score and counts by severity, methodology with every check's status and the severity rubric, findings, fixed-since-previous and technical appendix — as rendered by the console's HTML view (the PDF uses the same document). Raises 404 for an unknown scan and 409 while it is still running.  
Access: signed-in user.  
Parameters: `scan_id` (path, integer)  

**`GET /api/v1/vapt/scans/{scan_id}/report.pdf`** — Streams the PDF report of a finished scan: cover page with the company logo (or the company name as a wordmark when no logo is uploaded), table of contents, executive summary, scope and authorisation, methodology, one page per check with the snapshot of its requests/responses and screenshots, findings detail with evidence and remediation snippets, and a technical appendix. Raises 404 for an unknown scan and 409 while it is still running. Audited as vapt.report.download.  
Access: signed-in user.  
Parameters: `scan_id` (path, integer)  

**`GET /api/v1/vapt/screenshots/{shot_id}`** — Returns a screenshot (image/png) that the headless browser took of a target page during a scan, as listed on the scan's check records. Raises 404 for an unknown id.  
Access: signed-in user.  
Parameters: `shot_id` (path, integer)  

**`POST /api/v1/vapt/targets`** — Adds a web application to assess (analyst or admin). The URL is normalised (https:// assumed when no scheme is given; credentials, query and fragment removed) and a random verification token is created. When the hostname is a site or proxied host in this console's WAF the target is authorised at once (method waf); otherwise the response carries the token-file and DNS TXT instructions. Raises 422 for an invalid URL and 409 when the URL is already a target. Writes a vapt.target.create audit entry.  
Access: admin or analyst.  
Parameters: body: `url`: string; `label?`: string  

**`DELETE /api/v1/vapt/targets/{target_id}`** — Deletes a target together with its verifications, scans and findings (admin only). Raises 404 for an unknown target and 409 while one of its scans is running. Writes a vapt.target.delete audit entry with the number of scans removed.  
Access: admin.  
Parameters: `target_id` (path, integer)  

**`GET /api/v1/vapt/targets/{target_id}`** — Returns one target with its authorisation state, the token-file / DNS TXT verification instructions, every verification and written authorisation recorded for it (newest first) and its scan history (newest first, 100 at most). Raises 404 for an unknown target.  
Access: signed-in user.  
Parameters: `target_id` (path, integer)  

**`POST /api/v1/vapt/targets/{target_id}/authorisation`** — Records a written authorisation for a target (admin only): who authorised the assessment, the document or ticket reference, the date it was given, an optional end of validity and a scope note. These details are stored and printed on every report of the target. Raises 422 when the authorisation date is in the future or valid_until is before it. Audited as vapt.target.authorise.  
Access: admin.  
Parameters: `target_id` (path, integer); body: `authoriser_name`: string; `reference`: string; `authorised_on`: string; `valid_until?`: string; `scope_note?`: string  

**`POST /api/v1/vapt/targets/{target_id}/verify`** — Checks ownership of a target now (analyst or admin): http_token fetches /.well-known/guardlynx-verify-<token>.txt from the target host (content must equal the token), dns_txt looks for TXT "guardlynx-verify=<token>" on _guardlynx-verify.<host> or the host, waf re-checks that the hostname is a WAF site or proxied host in this console. Success authorises the target (token and DNS proofs stay valid for VAPT_VERIFY_TTL_DAYS); every attempt is stored with what was checked and is audited as vapt.target.verify. Returns the verification result and the updated target.  
Access: admin or analyst.  
Parameters: `target_id` (path, integer); body: `method`: string  

### Cloud

**`GET /api/v1/cloud/accounts`** — Lists the Oracle Cloud accounts: region, tenancy / user / compartment OCIDs, key fingerprint and a key hint (never the private key or passphrase), launch defaults, the last connection test and how many node jobs / load balancers use each. Admin only.  
Access: admin or analyst.  

**`POST /api/v1/cloud/accounts`** — Adds an Oracle Cloud API key: tenancy, user and compartment OCIDs (empty compartment = the tenancy), region, fingerprint, private key PEM and optional passphrase. The key must load with the passphrase and its public-key fingerprint must equal the given fingerprint (400 with the exact reason otherwise). The key and passphrase are stored Fernet-encrypted (CRED_ENC_KEY) and never returned. Admin only, audited. Raises 409 for a duplicate name.  
Access: admin or analyst.  
Parameters: body: `name`: string; `region`: string; `tenancy_ocid`: string; `user_ocid`: string; `fingerprint`: string; `compartment_ocid?`: string — empty = the tenancy (root compartment); `private_key`: string — PEM; stored encrypted, never returned; `passphrase?`: string; `defaults?`: object  

**`DELETE /api/v1/cloud/accounts/{aid}`** — Deletes an account (its encrypted key with it). Refused with 409 while node jobs are in flight or a Network Load Balancer created with it still exists — remove those first so no cloud resource is left unmanaged. Admin only, audited.  
Access: admin or analyst.  
Parameters: `aid` (path, integer)  

**`PATCH /api/v1/cloud/accounts/{aid}`** — Edits an account: name, region, OCIDs, launch defaults, or replaces the key (private_key + passphrase; the fingerprint must match the new key, or the stored key when only the fingerprint changes). Changing credentials clears the last test. Never returns the key. Admin only, audited. Raises 404 / 409 (name taken) / 400 (validation).  
Access: admin or analyst.  
Parameters: `aid` (path, integer); body: `name?`: string; `region?`: string; `tenancy_ocid?`: string; `user_ocid?`: string; `fingerprint?`: string; `compartment_ocid?`: string; `private_key?`: string; `passphrase?`: string; `defaults?`: object  

**`GET /api/v1/cloud/accounts/{aid}/availability-domains`** — Live: the region's availability domains (names). Admin only. 424/502 with OCI's message when the call fails.  
Access: signed-in user.  
Parameters: `aid` (path, integer)  

**`GET /api/v1/cloud/accounts/{aid}/images`** — Live (v9.1): every image the gateway VM can be launched from, compatible with the shape, grouped by OS family — `families`: [{os, version, label, source platform|custom|marketplace, supported, images: [{id, name, created, subscribed, listing_id?}], needs_agreement?}] ordered Oracle Linux, Ubuntu, the other platform images, custom images, then Marketplace listings for CentOS Stream / Rocky Linux / AlmaLinux (newest versions first). A Marketplace image whose terms were not accepted in the compartment is listed with `subscribed: false` — launching it fails until POST …/images/subscribe is called. `images` is the flat list (newest first per family) for older consoles; `note` explains a partial Marketplace lookup (missing policy). Families that cannot run the gateway installer (Windows) carry `supported: false`. Admin only.  
Access: signed-in user.  
Parameters: `aid` (path, integer); `shape` (query, string); `marketplace` (query, boolean, default True) — also look up CentOS Stream / Rocky / AlmaLinux Marketplace images  

**`GET /api/v1/cloud/accounts/{aid}/images/agreements`** — v9.1: the terms a Marketplace image requires before it can be launched — links to the publisher's EULA and Oracle's terms of use for that listing version (what POST …/images/subscribe accepts). Admin only.  
Access: signed-in user.  
Parameters: `aid` (path, integer); `listing_id` (query, string, required); `version` (query, string, required)  

**`POST /api/v1/cloud/accounts/{aid}/images/subscribe`** — v9.1: accept a Marketplace image's terms for the account's compartment (OCI App Catalog subscription: the agreements are fetched and signed for the listing version) so the image can be launched. Needs the OCI policy `manage app-catalog-listing` for the RADIS user. Admin only, audited (listing, version, the accepted links).  
Access: admin or analyst.  
Parameters: `aid` (path, integer); body: `listing_id`: string — App Catalog listing OCID; `version`: string — listingResourceVersion  

**`GET /api/v1/cloud/accounts/{aid}/instances`** — Live: running VMs of the compartment with their primary private / public IP — to pick the EXISTING gateway VM as a load balancer backend. Admin only.  
Access: signed-in user.  
Parameters: `aid` (path, integer)  

**`GET /api/v1/cloud/accounts/{aid}/shapes`** — Live: VM shapes offered in the AD (and for the image), with flexible OCPU / memory ranges. Admin only.  
Access: signed-in user.  
Parameters: `aid` (path, integer); `availability_domain` (query, string); `image_id` (query, string)  

**`GET /api/v1/cloud/accounts/{aid}/subnets`** — Live: the subnets of the account's compartment with their VCN, CIDR, public/private (prohibitPublicIpOnVnic) and AD (null = regional). Admin only.  
Access: signed-in user.  
Parameters: `aid` (path, integer)  

**`POST /api/v1/cloud/accounts/{aid}/test`** — Tests the API key against Oracle Cloud: reads the user (signature + key) and the region's availability domains, stores the result (ok, error, user name, ADs) and returns it. A failed test is a 200 with ok=false and OCI's message. Admin only, audited.  
Access: admin or analyst.  
Parameters: `aid` (path, integer)  

**`GET /api/v1/cloud/ssh-keys`** — Lists the admin SSH public keys with type, size, SHA256 fingerprint and whether they go into every gateway VM RADIS creates. Admin only.  
Access: admin or analyst.  

**`POST /api/v1/cloud/ssh-keys`** — Adds an SSH public key (ssh-ed25519, ssh-rsa ≥ 2048 bits, ecdsa-sha2-nistp256/384/521; one OpenSSH line). Rejects private keys, malformed keys and duplicates (409, same fingerprint). Admin only, audited.  
Access: admin or analyst.  
Parameters: body: `name`: string; `public_key`: string; `add_to_gateways?`: boolean  

**`DELETE /api/v1/cloud/ssh-keys/{kid}`** — Deletes a key from RADIS. VMs created earlier keep it in their authorized_keys (remove it there by hand). Admin only, audited. Raises 404.  
Access: admin or analyst.  
Parameters: `kid` (path, integer)  

**`PATCH /api/v1/cloud/ssh-keys/{kid}`** — Renames a key or changes whether it goes into new gateway machines (existing VMs keep their keys). Admin only, audited. Raises 404.  
Access: admin or analyst.  
Parameters: `kid` (path, integer); body: `name?`: string; `add_to_gateways?`: boolean  

**`DELETE /api/v1/cloud/ssh-keys/{kid}/private-key`** — v9.15.1: removes the stored private half of a key. Hosts that are reached with it can no longer be reached from the console until it is stored again or another key is chosen for them. The public key and the machines are not touched. Admin only, audited. Raises 404.  
Access: admin or analyst.  
Parameters: `kid` (path, integer)  

**`PUT /api/v1/cloud/ssh-keys/{kid}/private-key`** — v9.15.1: stores the PRIVATE half of an SSH key, so that the console can sign in to the gateway machines this key was attached to when they were created (restart, host logs, Update gateways) - without preparing each host. The key must be the pair of the stored public key (400 when its fingerprint differs), a passphrase-protected key needs `passphrase`. It is stored Fernet-encrypted without the passphrase, is never returned by any endpoint and never written to a log or the audit log (the audit entry holds the fingerprint). Admin only. Raises 404, 400 for an unreadable key or a wrong pair.  
Access: admin or analyst.  
Parameters: `kid` (path, integer); body: `private_key`: string — the private half, OpenSSH or PEM text; `passphrase?`: string  

### WAF nodes

**`POST /api/v1/waf-cloud/enable-ha`** — Enable HA — Automatic in Oracle Cloud: runs the preflight (400 with the exact fixes, nothing created), creates an active-active group, moves the chosen existing gateways in (each with its OCI instance or private IP as load balancer backend), registers 1–3 new gateways and starts one job per VM (cloud-init with a one-time code → gateway online → OCI Network Load Balancer, TCP 80/443, FIVE_TUPLE, client IP preserved). Admin only, audited. Raises 404 for unknown account / sites / provider / gateway, 409 for a duplicate group name.  
Access: admin or analyst.  
Parameters: body: `name`: string; `description?`: string; `all_sites?`: boolean; `site_ids?`: integer[]; `dns_provider_id?`: integer; `existing?`: ExistingNode[]; `automatic`: AutoSpec  

**`DELETE /api/v1/waf-cloud/groups/{gid}/lb`** — Deletes the group's Network Load Balancer in Oracle Cloud (the gateways keep running; traffic to the NLB IP stops — move DNS first). Refused (409) while node jobs of the group are in flight. Admin only, audited. Raises 404 when there is none.  
Access: admin or analyst.  
Parameters: `gid` (path, integer)  

**`GET /api/v1/waf-cloud/groups/{gid}/lb`** — The group's OCI Network Load Balancer: state, public IP, backends (planned / adding / added / removing) and the hostnames to point at it. data=null when the group has none. Raises 404 for an unknown group.  
Access: signed-in user.  
Parameters: `gid` (path, integer)  

**`POST /api/v1/waf-cloud/groups/{gid}/lb/dns/apply`** — Applies exactly the previewed change (409 when the records changed since), records it under Proxy → DNS changes (revertable) and audits it. Admin only. Raises 400 for the manual provider.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `ttl?`: integer; `plan_hash`: string  

**`POST /api/v1/waf-cloud/groups/{gid}/lb/dns/plan`** — Preview: the A/AAAA records of every proxied hostname of the group at its API DNS provider become exactly the load balancer's public IP. Returns the diff, warnings and plan_hash; nothing is changed. Admin only. Raises 400 without an NLB IP or DNS provider.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `ttl?`: integer  

**`POST /api/v1/waf-cloud/groups/{gid}/nodes`** — Add node — Automatic in Oracle Cloud, on an existing group: preflight (400, nothing created), 1–3 new gateways + VM jobs; the group becomes active-active. When the group has no load balancer yet and nlb=true, one is created with the existing nodes given in `existing` (OCI instance or private IP each) plus the new VMs; with a load balancer the new VMs are added as backends. Admin only, audited. Raises 404 / 409.  
Access: admin or analyst.  
Parameters: `gid` (path, integer); body: `automatic`: AutoSpec; `existing?`: ExistingNode[] — nodes already in the group to put behind a NEW load balancer  

**`GET /api/v1/waf-cloud/jobs`** — Node jobs (automatic and manual), newest first: state (running / waiting / failed / done / removing / remove_failed / removed), the step list with done / current / failed, the timeline, elapsed time, error, IPs and the actions possible (retry, remove, regenerate, dismiss).  
Access: signed-in user.  
Parameters: `group_id` (query, integer); `include_removed` (query, boolean, default False)  

**`DELETE /api/v1/waf-cloud/jobs/{jid}`** — Deletes the record of a removed node job (only state removed). Admin only, audited.  
Access: admin or analyst.  
Parameters: `jid` (path, integer)  

**`GET /api/v1/waf-cloud/jobs/{jid}`** — One node job with its full step timeline. Raises 404.  
Access: signed-in user.  
Parameters: `jid` (path, integer)  

**`POST /api/v1/waf-cloud/jobs/{jid}/installer`** — Issues a new one-time code for a manual node and returns its one-line installer (shown once; the previous code stops working). Using it on a node that already runs issues a new token (the old one stops). Admin only, audited. Raises 404, 409 for automatic or removed jobs.  
Access: admin or analyst.  
Parameters: `jid` (path, integer); body: `hours?`: number  

**`POST /api/v1/waf-cloud/jobs/{jid}/remove`** — Removes the node: takes it out of the group's Network Load Balancer (both backend sets), terminates its VM in Oracle Cloud (automatic nodes; boot volume deleted) and unregisters the gateway — step by step on the job, Retry when a step fails. Manual nodes' servers keep running the container (stop it there). Admin only, audited. Raises 404 / 409.  
Access: admin or analyst.  
Parameters: `jid` (path, integer)  

**`POST /api/v1/waf-cloud/jobs/{jid}/retry`** — Retries a failed job from the step that failed (a failed launch gets a new one-time code and OCI retry token; a failed removal continues removing). Admin only, audited. Raises 404, 409 when the job has not failed.  
Access: admin or analyst.  
Parameters: `jid` (path, integer)  

**`GET /api/v1/waf-cloud/overview`** — Everything WAF → Admin needs for adding nodes: whether Oracle Cloud accounts exist (their summary with defaults for admins), SSH keys (fingerprints), the node jobs with their step timelines (removed ones only with include_removed), every group's Network Load Balancer, the automatic-scaling readiness per group (why it would or would not act), the suggested RADIS URL for new nodes and the GeoIP files the server can hand to new nodes. v9.11.0: `cloud_load_balancers` - for a group behind a Linode NodeBalancer: its `public_ip`, `hostname`, `name`, `ports`, whether RADIS created it and the `dns_hint` (which hostnames to point at it); `error` when Linode could not be asked for the address.  
Access: admin.  
Parameters: `group_id` (query, integer); `include_removed` (query, boolean, default False)  

**`POST /api/v1/waf-cloud/preflight`** — Checks an automatic node spec in Oracle Cloud without creating anything: API key, subnet (public IP allowed?), default route (NAT / internet gateway), security lists (TCP 80/443 from 0.0.0.0/0, egress to RADIS), the RADIS URL the VM will call (refuses localhost; warns for a private address outside the VCN), shape / OCPUs / memory in the AD for the image, the NLB subnet (public, 80/443 open) and SSH keys. Returns the checks with exact fixes and ok=true when there is no error. Admin only.  
Access: admin or analyst.  
Parameters: body: `account_id`: integer; `count?`: integer; `shape`: string; `ocpus?`: number; `memory_gb?`: number; `image_id`: string; `availability_domain`: string; `subnet_id`: string; `assign_public_ip?`: boolean; `boot_volume_gb?`: integer; `ssh_key_ids?`: integer[] — null = every key flagged 'add to new gateway machines'; `nlb?`: boolean — put an OCI Network Load Balancer in front of the group; `nlb_subnet_id?`: string — public subnet for the NLB (default: the node subnet); `control_url?`: string — RADIS URL the new VMs call (default: this console's); `group_id?`: integer  

### Threat intelligence

**`GET /api/v1/threat/allowlist`** — The allow list: indicators never flagged or blocked whatever the feeds say (an IP, a CIDR covering IPs, a domain and its subdomains, a URL, a hash).  
Access: signed-in user.  

**`POST /api/v1/threat/allowlist`** — Adds an allow-list entry and lifts every automatic block of that indicator (kept ones too — the admin says it is fine). Analyst or admin; 400 for a malformed value; 409 if present.  
Access: signed-in user.  
Parameters: body: `type?`: string; `value`: string; `note?`: string  

**`DELETE /api/v1/threat/allowlist/{aid}`** — Removes an allow-list entry (the feeds' verdict applies again). Analyst or admin; 404 if unknown.  
Access: signed-in user.  
Parameters: `aid` (path, integer)  

**`POST /api/v1/threat/block`** — Blocks one indicator now from the search drawer with the auto-block policy's scopes (WAF / endpoints / email) and marks it kept-by-admin; records a manual malicious indicator when none is known. Analyst or admin.  
Access: signed-in user.  
Parameters: body: `type?`: string; `value`: string; `note?`: string  

**`GET /api/v1/threat/blocks`** — Everything automatic blocking (and custom rules) put on a block list: indicator, source, reason, where (blocklist / software / email), kept-by-admin flag, released when / why.  
Access: signed-in user.  
Parameters: `include_released` (query, boolean, default False)  

**`POST /api/v1/threat/blocks/{bid}/keep`** — Marks an automatic block `kept_by_admin`: it stays when the indicator ages out or turns clean (toggle: a kept block becomes automatic again). Admin only; 404 if unknown.  
Access: admin or analyst.  
Parameters: `bid` (path, integer)  

**`POST /api/v1/threat/blocks/{bid}/release`** — Lifts one automatic block now (the indicator stays in the database; it is not blocked again until it is seen again with a blockable verdict). Analyst or admin; 404 / 409.  
Access: signed-in user.  
Parameters: `bid` (path, integer)  

**`GET /api/v1/threat/hits`** — Indicator and rule matches of the last `hours`: when, what matched (indicator / rule), the event (agent, site, type), the verdict and what was done (seen / alert / blocked / dry_run / kill / tag / error). Filter by text, action, kind, rule or agent. Paginated, newest first.  
Access: signed-in user.  
Parameters: `hours` (query, integer, default 24); `q` (query, string); `action` (query, string); `kind` (query, string) — indicator | rule; `rule_id` (query, integer); `agent` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`POST /api/v1/threat/indicators`** — Adds (or updates) a manual indicator (source `manual`): type ip | cidr | domain | url | sha256 | md5 | path, verdict malicious / suspicious / clean, score, note, optional expiry. The response area calls this from the IP / process / file drill-downs. With `block_now` it is blocked at once through the auto-block policy's scopes (WAF / endpoints / email) regardless of dry-run. Analyst or admin; 400 for a malformed value.  
Access: signed-in user.  
Parameters: body: `type?`: string — ip | cidr | domain | url | sha256 | md5 | path (guessed when omitted); `value`: string; `verdict?`: string — malicious | suspicious | clean; `score?`: integer; `note?`: string; `categories?`: string[]; `malware_family?`: string; `expires_hours?`: integer — empty = never; `block_now?`: boolean — also block it now with the auto-block policy's scopes (even in dry-run)  

**`DELETE /api/v1/threat/indicators/{iid}`** — Deletes one indicator row (manual rows by an analyst; feed rows by an admin — they come back on the next download unless the source is disabled). 404 if unknown.  
Access: admin or analyst.  
Parameters: `iid` (path, integer)  

**`GET /api/v1/threat/policy`** — The automatic-blocking policy: enabled, dry_run (alert only), which verdicts / score / indicator types / sources are blocked, where (WAF, endpoints + direction, email), the exception list, unblock_on_clean, raise_alerts, and who last changed it.  
Access: signed-in user.  

**`PUT /api/v1/threat/policy`** — Updates the fields present in the body (validated: types ⊂ ip cidr domain url sha256, direction inbound/outbound/both, exceptions are IPs / CIDRs / domains / hashes) and audits the change. Admin only; 400 on invalid input.  
Access: admin or analyst.  
Parameters: body: `enabled?`: boolean; `dry_run?`: boolean; `block_malicious?`: boolean; `block_suspicious?`: boolean; `min_score?`: integer; `types?`: string[]; `scope_waf?`: boolean; `scope_endpoints?`: boolean; `endpoint_direction?`: string; `scope_email?`: boolean; `sources?`: string[]; `exceptions?`: string[]; `unblock_on_clean?`: boolean; `raise_alerts?`: boolean  

**`GET /api/v1/threat/rules`** — Every custom rule by priority, with hit counts (total and last 24 h) and the last error.  
Access: signed-in user.  

**`POST /api/v1/threat/rules`** — Saves a custom rule (see threat/policy.py for the shape). Validated server-side with one message per problem (400). Analyst or admin.  
Access: signed-in user.  
Parameters: body: object  

**`GET /api/v1/threat/rules/schema`** — What the policy editor needs: event types, the fields of each, the operators, the actions available per event type and the default field of each action.  
Access: signed-in user.  

**`POST /api/v1/threat/rules/test`** — "Test against the last 24 h": validates the rule (400 with every problem), evaluates it over the stored events of its type (up to 50 000 rows) and returns how many matched, which groups would have fired for a windowed rule, a sample of the events and what each action WOULD have done. Nothing is blocked, killed or alerted.  
Access: signed-in user.  
Parameters: body: `rule`: object; `hours?`: integer  

**`DELETE /api/v1/threat/rules/{rid}`** — Deletes a rule (its hits stay in the history). Analyst or admin; 404 if unknown.  
Access: signed-in user.  
Parameters: `rid` (path, integer)  

**`PUT /api/v1/threat/rules/{rid}`** — Replaces a rule's definition (validated like create; a partial body with only `enabled` / `dry_run` toggles those). Analyst or admin; 404 if unknown.  
Access: signed-in user.  
Parameters: `rid` (path, integer); body: object  

**`GET /api/v1/threat/rules/{rid}/hits`** — The latest hits of one rule (what matched, what was done).  
Access: signed-in user.  
Parameters: `rid` (path, integer); `hours` (query, integer, default 168)  

**`GET /api/v1/threat/search`** — Finds indicators whose value, malware family or note contains `q`, worst first. When `q` is itself an IP / domain / URL / hash, `exact` carries its merged verdict (every source's view, allow list, recent hits and blocks) even when no row contains it.  
Access: signed-in user.  
Parameters: `q` (query, string, required); `limit` (query, integer, default 100)  

**`GET /api/v1/threat/sources`** — Configured threat sources (API keys never returned — a hint only) with last run / last error / indicator counts and the live quota counters; the free-feed catalogue (what can be added, which are already configured); and the engine state (queue, watermarks, last tick).  
Access: signed-in user.  

**`POST /api/v1/threat/sources`** — Adds a source. `kind` gti (Google Threat Intelligence / VirusTotal v3 key — one per server), safe_browsing (Google Safe Browsing API key — one per server) or feed (`source_id` from the catalogue, optional abuse.ch `auth_key`). Keys are Fernet-encrypted with CRED_ENC_KEY and never returned. Quotas (`rate_per_minute` / `rate_per_day`) and `ioc_stream` go to config. Run Test afterwards. Admin only; 400 on a bad kind / id / key, 409 when it exists.  
Access: admin or analyst.  
Parameters: body: `kind`: string — gti | safe_browsing | feed; `source_id?`: string — feed id from the catalogue (feeds only); `name?`: string; `api_key?`: string — GTI / Safe Browsing API key (stored encrypted); `auth_key?`: string — abuse.ch Auth-Key (feeds, optional); `url?`: string — override the feed URL (feeds only); `enabled?`: boolean; `schedule_minutes?`: integer; `rate_per_minute?`: integer; `rate_per_day?`: integer; `ioc_stream?`: boolean — GTI: also poll the IoC Stream on the schedule  

**`POST /api/v1/threat/sources/feeds`** — Adds every free feed of the catalogue that is not configured yet (enabled, hourly). Admin only. Returns the added ids.  
Access: admin or analyst.  

**`DELETE /api/v1/threat/sources/{sid}`** — Removes a source and every indicator it contributed (automatic blocks that came only from it are lifted on the next sweep unless kept). Admin only.  
Access: admin or analyst.  
Parameters: `sid` (path, integer)  

**`PATCH /api/v1/threat/sources/{sid}`** — Changes name / enabled / schedule / quota / IoC Stream, or replaces the key (`api_key` or `auth_key`; the old one is overwritten, never shown). Admin only; 404 if unknown.  
Access: admin or analyst.  
Parameters: `sid` (path, integer); body: `name?`: string; `api_key?`: string; `auth_key?`: string; `url?`: string; `enabled?`: boolean; `schedule_minutes?`: integer; `rate_per_minute?`: integer; `rate_per_day?`: integer; `ioc_stream?`: boolean  

**`POST /api/v1/threat/sources/{sid}/run`** — Fetches the feed (or the GTI IoC Stream) now and stores the indicators; returns new / refreshed / stale counts or the error. Analyst or admin.  
Access: signed-in user.  
Parameters: `sid` (path, integer)  

**`POST /api/v1/threat/sources/{sid}/test`** — A REAL call: GTI looks up 8.8.8.8 (and says whether the key carries the GTI assessment or is a plain VirusTotal key), Safe Browsing checks Google's test URL, a feed is downloaded and parsed (nothing stored). Records last_test_ok / last_error. Admin only.  
Access: admin or analyst.  
Parameters: `sid` (path, integer)  

**`GET /api/v1/threat/stats`** — Threat database statistics: live indicators by type / source (with last update) / verdict, rows expiring within 24 h, the lookup cache, hits in the last 24 h by action, allow-list size and the in-memory match index.  
Access: signed-in user.  

**`GET /api/v1/threat/status`** — Engine state: started / last tick, last feed runs, lookup queue, enrichment counters, poll watermarks of the WAF / firewall / email tables.  
Access: signed-in user.  

**`GET /api/v1/threat/verdict`** — The threat verdict of one indicator for drill-downs: {verdict, score, source, categories, malware_family, sources, allow_listed} plus every source's view, the allow-list entry, recent hits and automatic blocks. With `lookup=1` and nothing known locally, a live GTI / Safe Browsing lookup is made (cached by TTL; a quota wait is reported, not awaited). 400 for a malformed value.  
Access: signed-in user.  
Parameters: `type` (query, string) — ip | cidr | domain | url | sha256 | md5 | path (guessed when omitted); `value` (query, string, required); `lookup` (query, boolean, default False) — ask Google Threat Intelligence / Safe Browsing now when nothing is known (quota permitting)  

### VPN

**`GET /api/v1/vpn/connections`** — Lists VPN connections with live state (refreshed from the sidecar when it is reachable) and the sidecar's health. Secrets are never included; config_summary carries only endpoint, tunnel address, key fingerprints, IDs and proposals. Admin only.  
Access: admin or analyst.  

**`POST /api/v1/vpn/connections`** — Adds a connection. kind wireguard: a wg-quick file in config_text or the fields; openvpn: the .ovpn profile in config_text (inline <ca>/<cert>/<key>; username/password when it uses auth-user-pass); ipsec: the IKEv2 fields (remote gateway, PSK or client certificate + key + CA, IDs, proposals). routes = the LAN networks to send through the tunnel (default: the file's AllowedIPs / route lines); each is checked against the server's own networks (Docker bridge, loopback, 0.0.0.0/0 are refused with the reason) and against other connections (409 on overlap). Everything secret is stored Fernet-encrypted and never returned. With auto_connect the manager brings it up at once and after every restart. Admin only, audited. 400 names the exact problem.  
Access: admin or analyst.  
Parameters: body: `name`: string; `kind`: string — wireguard | openvpn | ipsec; `config_text?`: string — wg-quick file or .ovpn profile (paste or file); `fields?`: object — WireGuard fields (private_key, address, peer_public_key, endpoint, preshared_key, persistent_keepalive, mtu) or IPsec fields (remote_gateway, auth, psk, local_id, remote_id, client_cert, client_key, ca_cert, ike_proposal, esp_proposal, local_ts, virtual_ip, dpd_delay); `username?`: string — OpenVPN auth-user-pass; `password?`: string; `routes?`: string[] — LAN networks sent through the tunnel (CIDR); `dns?`: string[]; `auto_connect?`: boolean; `enabled?`: boolean  

**`DELETE /api/v1/vpn/connections/{cid}`** — Disconnects (if up) and deletes the connection, its encrypted configuration and its events. Admin only, audited.  
Access: admin or analyst.  
Parameters: `cid` (path, integer)  

**`GET /api/v1/vpn/connections/{cid}`** — One connection (public fields, never the configuration) with its last 50 events. Admin only.  
Access: admin or analyst.  
Parameters: `cid` (path, integer)  

**`PATCH /api/v1/vpn/connections/{cid}`** — Edits a connection: name, routes, DNS, auto-connect, enabled, and the configuration when sent (config_text replaces the file; `fields` are merged over the stored ones for WireGuard / IPsec — an empty psk / private_key keeps the stored value; username/password update an OpenVPN profile's credentials). The whole configuration is re-validated. A connected tunnel keeps running on the old configuration until Disconnect + Connect (the response says so). Admin only, audited.  
Access: admin or analyst.  
Parameters: `cid` (path, integer); body: `name?`: string; `config_text?`: string; `fields?`: object; `username?`: string; `password?`: string; `routes?`: string[]; `dns?`: string[]; `auto_connect?`: boolean; `enabled?`: boolean  

**`POST /api/v1/vpn/connections/{cid}/connect`** — Sends the configuration to the sidecar and brings the tunnel up (desired = up; the manager keeps retrying with back-off if it drops). Returns the connection with its new state; a failure is a 200 with state error, last_error and last_fix (what to change). 409 when the connection is disabled, 503 when the sidecar is unreachable. Admin only, audited.  
Access: admin or analyst.  
Parameters: `cid` (path, integer)  

**`POST /api/v1/vpn/connections/{cid}/disconnect`** — Brings the tunnel down and sets desired = down, so auto-connect does not bring it back until Connect is pressed again. Admin only, audited.  
Access: admin or analyst.  
Parameters: `cid` (path, integer)  

**`GET /api/v1/vpn/connections/{cid}/events`** — The connection's event log, newest first: connect / connected / disconnect / error / handshake_lost / test / saved / sidecar with level, detail and actor. Admin only.  
Access: admin or analyst.  
Parameters: `cid` (path, integer); `limit` (query, integer, default 100)  

**`POST /api/v1/vpn/connections/{cid}/test`** — Reachability test from inside the sidecar (the API's network namespace): ping (3 probes, avg RTT), optional TCP connect to host:port, traceroute summary (12 hops max) and which interface the kernel would use for the host (via_tunnel). The host should be inside one of the connection's routes — the response says when it is not. The result is stored as last_test and logged as an event. Admin only, audited; 503 when the sidecar is unreachable.  
Access: admin or analyst.  
Parameters: `cid` (path, integer); body: `host`: string — IP or host name inside the LAN; `port?`: integer; `traceroute?`: boolean  

**`GET /api/v1/vpn/server`** — The remote-access server: configuration (protocol, UDP port, subnet, public endpoint, pushed routes, DNS, full access), live state from the sidecar (listening, peers, ip_forward, firewall), the CA / server-key fingerprints, every profile with its live facts (connected, endpoint, handshake, bytes), the sidecar health and a warning when the configured port is not the one docker-compose publishes. Never a key. Admin only.  
Access: admin or analyst.  

**`PUT /api/v1/vpn/server`** — Saves the configuration and generates the key material on first save (OpenVPN: CA + server certificate + tls-crypt key; WireGuard: server key pair). 400 names the problem (subnet not private / too small, port used by RADIS, default route pushed, endpoint with a port). Changing the protocol is refused (409) while active profiles of the old protocol exist — revoke them first. A running server keeps the old settings until Stop + Start (the response says so). Admin only, audited.  
Access: admin or analyst.  
Parameters: body: `protocol`: string — openvpn | wireguard; `port`: integer; `subnet`: string — clients' network, e.g. 10.88.0.0/24; the server takes .1; `public_endpoint`: string — public IP / DNS name remote machines connect to; `push_routes?`: string[] — extra networks routed through the tunnel (CIDR); `dns?`: string[]; `full_access?`: boolean  

**`GET /api/v1/vpn/server/enroll-command`** — Installation page → "Enroll through VPN": creates an agent profile (kind agent, bound to a one-time enrollment token) and returns the install command. Linux: `setup.sh --vpn` fetches the profile with the token, installs openvpn / wireguard-tools from the distro repository, enables openvpn-client@guardlynx / wg-quick@guardlynx and points SERVER_IP at the server's tunnel address. Windows: WireGuard is installed silently from the official MSI (URL in the response; copy it next to the script on a PC without internet) and the profile becomes a tunnel service; OpenVPN on Windows is not automated — the response says what to install first. 409 when the server is not running. Admin only, audited. v9.3: `server` = the address picked on the Installation page (the installer downloads from it before the tunnel is up; inside the tunnel the agent uses the server's tunnel address); `commands` holds the shell-labelled cards {id, os, shell, label, command, what} for Windows PowerShell / cmd.exe and Linux bash.  
Access: admin or analyst.  
Parameters: `os` (query, string, required); `agent_name` (query, string, required); `group_name` (query, string); `server` (query, string)  

**`GET /api/v1/vpn/server/events`** — The server's event log, newest first: saved / start / running / stop / error / profile_added / downloaded / revoked / renamed / peer_up / peer_down with level, detail, actor and profile id. Admin only.  
Access: admin or analyst.  
Parameters: `limit` (query, integer, default 100)  

**`POST /api/v1/vpn/server/profile-by-token`** — Called by the installers (no login; rate-limited per IP) with the enrollment token from a VPN install command, *before* POST /agent-enroll burns it: returns the agent's profile text once (protocol, file name, the server's tunnel address, MQTT port) and erases the key on the server. 401 for a token that is unknown, used, expired, revoked, for another agent or without a VPN profile; 410 when the profile was already fetched.  
Access: signed-in user.  
Parameters: body: `token`: string; `agent_name`: string  

**`GET /api/v1/vpn/server/profiles`** — Every client profile (active first) with kind, protocol, tunnel address, certificate name / public key, whether it can still be downloaded, live state (connected, real endpoint, handshake age, bytes), who created / downloaded / revoked it. Admin only.  
Access: admin or analyst.  

**`POST /api/v1/vpn/server/profiles`** — Adds a client of the server's current protocol: next free tunnel address, its own certificate (OpenVPN, serial from the CA) or key pair + preshared key (WireGuard). The key material stays encrypted on the server until the profile is downloaded once. Applied live when the server is running. 409 when the server is not configured or the name exists. Admin only, audited.  
Access: admin or analyst.  
Parameters: body: `name`: string; `kind?`: string — agent | user | site  

**`DELETE /api/v1/vpn/server/profiles/{pid}`** — Deletes a revoked profile and its events (409 while it is active — revoke first, so the CRL keeps its serial). Admin only, audited.  
Access: admin or analyst.  
Parameters: `pid` (path, integer)  

**`PATCH /api/v1/vpn/server/profiles/{pid}`** — Renames a profile (the certificate name / key and the address stay). 409 on a duplicate name. Admin only, audited.  
Access: admin or analyst.  
Parameters: `pid` (path, integer); body: `name`: string  

**`GET /api/v1/vpn/server/profiles/{pid}/download`** — The client profile as a file (`.ovpn` with inline ca/cert/key/tls-crypt, or a wg-quick `.conf`) — exactly once: the client key is erased from the server afterwards and a second call is a 410 that says who downloaded it and when. 409 before the public endpoint is set. Admin only, audited.  
Access: admin or analyst.  
Parameters: `pid` (path, integer)  

**`POST /api/v1/vpn/server/profiles/{pid}/revoke`** — Revokes the profile: OpenVPN → the CRL is rebuilt and pushed to the sidecar, a connected client is killed through the management socket; WireGuard → the peer is removed from the interface. The stored key is erased. The response notes when the live apply failed (restart the server). Admin only, audited.  
Access: admin or analyst.  
Parameters: `pid` (path, integer)  

**`POST /api/v1/vpn/server/quick-start`** — v9.7.2 - one button: when the server was never configured, saves it with defaults (WireGuard, the UDP port docker-compose publishes, client network 10.88.0.0/24, public endpoint = the host name or address this console is opened with - PUBLIC_BASE_URL when set) and starts it; when it is configured, just starts it. Started means enabled: RADIS brings it back after a restart or an update until Stop is pressed. The answer is the server as GET returns it, plus `defaults_applied` (the values that were chosen, to check). 409 when the address in the browser is not one remote machines can use (localhost) - Configure it then; 503 when the VPN container is not running. Admin only, audited (vpn.server.save / vpn.server.start).  
Access: admin or analyst.  

**`POST /api/v1/vpn/server/start`** — Sends the server configuration, the CRL / peer list and the key material to the sidecar and brings the server up (enabled = true: the manager restarts it after a sidecar or API restart). A failure is a 200 with state error, last_error and last_fix. 409 when not configured, 503 when the sidecar is unreachable. Admin only, audited.  
Access: admin or analyst.  

**`POST /api/v1/vpn/server/stop`** — Stops the server (every client is disconnected) and sets enabled = false so the manager does not bring it back until Start is pressed. Admin only, audited.  
Access: admin or analyst.  

**`POST /api/v1/vpn/sidecar/check`** — Probes the sidecar's /health now and returns it: reachable, tools found (wg, openvpn, ipsec), kernel WireGuard or userspace fallback, /dev/net/tun, token set, active tunnels — with the exact reason and command when it is not reachable. Admin only.  
Access: admin or analyst.  

**`GET /api/v1/vpn/status`** — Sidecar reachability (and its /health: tools, kernel WireGuard or userspace fallback) plus every connection's public state (name, kind, routes, state, since, handshake age, bytes, assigned IP, endpoint, last error + fix — never a key). With ?host=<ip>, data.host.tunnel says whether that address is inside a tunnel route and whether that tunnel is down, for pages that monitor a host behind the VPN (DB health banner). Any logged-in user.  
Access: signed-in user.  
Parameters: `host` (query, string)  

### Cloud monitoring

**`GET /api/v1/cloudmon/accounts`** — Lists the monitored cloud accounts with provider, non-secret config, regions, schedules, API budget, the last sync (ok / error / summary counts), the last test and the current resource counts per type. Credentials are never returned (only a hint such as "access key AKIA…MPLE").  
Access: signed-in user.  

**`POST /api/v1/cloudmon/accounts`** — Adds a monitored account. OCI: picks an existing API key (oci_account_id) and compartments; AWS: access key + secret (+ role ARN / external ID); Azure: tenant / client / secret + subscriptions; GCP: service-account JSON + projects; Linode: token. Secrets are validated for shape, Fernet-encrypted and never returned. Schedules (inventory_min, metrics_min, events_min, flows_min, cost_hours) and budget_per_min default to 10/5/5/5/24 and 60. Admin only, audited; 409 for a duplicate name.  
Access: admin or analyst.  
Parameters: body: `provider`: string; `name`: string; `regions?`: string[]; `enabled?`: boolean; `schedules?`: object; `budget_per_min?`: integer; `retention_days?`: integer; `config?`: object; `oci_account_id?`: integer; `access_key_id?`: string; `secret_access_key?`: string; `tenant_id?`: string; `client_id?`: string; `client_secret?`: string; `service_account_json?`: string; `token?`: string  

**`GET /api/v1/cloudmon/accounts/help`** — What the Add-account form asks per provider and the read-only policy to grant: AWS IAM policy JSON (ReadOnly + ce:GetCostAndUsage), Azure roles (Reader + Cost Management Reader), GCP roles (Viewer, Monitoring Viewer, Logs Viewer), OCI IAM policy statements, Linode token scopes.  
Access: signed-in user.  

**`DELETE /api/v1/cloudmon/accounts/{aid}`** — Deletes an account and everything collected for it (resources, metrics, events, findings, costs, flows). Admin only, audited.  
Access: admin or analyst.  
Parameters: `aid` (path, integer)  

**`PATCH /api/v1/cloudmon/accounts/{aid}`** — Edits an account: name, regions, enabled, schedules, budget, retention, config (merged) and — when given — new secrets (blank keeps the stored ones). The provider cannot change. Admin only, audited.  
Access: admin or analyst.  
Parameters: `aid` (path, integer); body: `provider?`: string; `name?`: string; `regions?`: string[]; `enabled?`: boolean; `schedules?`: object; `budget_per_min?`: integer; `retention_days?`: integer; `config?`: object; `oci_account_id?`: integer; `access_key_id?`: string; `secret_access_key?`: string; `tenant_id?`: string; `client_id?`: string; `client_secret?`: string; `service_account_json?`: string; `token?`: string  

**`POST /api/v1/cloudmon/accounts/{aid}/sync`** — Runs a sync now for the given feeds (inventory, metrics, events, findings, cost, flows; default all) within the account's API budget and returns the summary (counts, calls, throttles, notes). Admin or analyst, audited.  
Access: admin.  
Parameters: `aid` (path, integer); body: SyncIn  

**`POST /api/v1/cloudmon/accounts/{aid}/test`** — Checks the credentials with the provider's identity call (OCI GetUser, AWS STS GetCallerIdentity, Azure subscriptions list, GCP instances list, Linode profile + one call per token scope) and stores the result. A failed test is a 200 with ok=false and the provider's message. Linode: a valid token that lacks some scopes passes, and last_test_detail lists scopes {label: ok|missing}, missing[] and how to create a token with them. Admin only, audited.  
Access: admin or analyst.  
Parameters: `aid` (path, integer)  

**`GET /api/v1/cloudmon/catalog`** — Pickers: providers, accounts (id, name, provider), regions and resource types seen in the inventory, the normalised metric names per resource type with units — built from what is stored, no sample values.  
Access: signed-in user.  

**`GET /api/v1/cloudmon/costs/delta`** — The cost delta report: this vs last month (default), last 7 days vs the previous 7, this vs last quarter, custom periods or one month (month:YYYY-MM, as the trend bars open it), grouped by service / account / region / tag:<key> / resource; partial periods normalised to the full period (raw figures included); totals of increases, decreases, new and removed lines; each line carries a plain "why" built from the inventory (first seen / gone / state), audit events (shape change by whom, created / terminated by whom) and usage (storage / egress growth, idle CPU). v9.6.6: `1d` = yesterday vs the day before; `account` (a cloud account id) and `service` (names, comma separated) narrow the report, e.g. the Database service of one account; the answer repeats them in `filters`.  
Access: signed-in user.  
Parameters: `period` (query, string, default month) — month | 7d | 1d | quarter | custom | month:YYYY-MM; `by` (query, string, default service); `min_abs` (query, number, default 0); `only` (query, string, default all); `account` (query, integer); `service` (query, string) — v9.6.6: one or more service names, comma separated (as GET /cloudmon/costs/services lists them); `start` (query, string); `end` (query, string); `prev_start` (query, string); `prev_end` (query, string)  

**`GET /api/v1/cloudmon/costs/export.csv`** — The delta report as CSV, with the same `account` / `service` filters as the report (key, account, previous raw, current raw, previous normalised, current normalised, delta, delta %, status, why).  
Access: signed-in user.  
Parameters: `period` (query, string, default month); `by` (query, string, default service); `account` (query, integer); `service` (query, string); `start` (query, string); `end` (query, string); `prev_start` (query, string); `prev_end` (query, string)  

**`GET /api/v1/cloudmon/costs/export.pdf`** — The delta report as a PDF with the same `account` / `service` filters (the same document the scheduled report type `cloud_cost` sends daily / weekly / monthly).  
Access: signed-in user.  
Parameters: `period` (query, string, default month); `by` (query, string, default service); `account` (query, integer); `service` (query, string)  

**`GET /api/v1/cloudmon/costs/services`** — v9.6.6: the service names that have cost lines in the last `days` days (of one cloud account, or of all), with the amount of that window - what the cost delta report's Service filter offers.  
Access: signed-in user.  
Parameters: `account` (query, integer); `days` (query, integer, default 100)  

**`GET /api/v1/cloudmon/costs/summary`** — Month to date, linear forecast and last month per account, split into Compute / Database / Storage / Network-LB / Other by service name; the biggest mover against last month; idle spend (stopped instances with volumes, unattached volumes, instances under 5% CPU for 30 days) and which accounts have no cost feed (GCP without billing export).  
Access: signed-in user.  

**`GET /api/v1/cloudmon/costs/thresholds`** — The CLOUD-COST-SPIKE thresholds: default Δ % and Δ amount plus overrides per account / service / tag (stored in the rule's params, editable here and under Policies → Detection rules).  
Access: signed-in user.  

**`PUT /api/v1/cloudmon/costs/thresholds`** — Saves the CLOUD-COST-SPIKE thresholds (default pct / amount, overrides [{scope, match, pct, amount}]). Admin only, audited.  
Access: admin or analyst.  
Parameters: body: `default_pct?`: number; `default_amount?`: number; `overrides?`: object[]  

**`GET /api/v1/cloudmon/costs/trend`** — 12-month cost trend per account (or provider / service / category) with a linear forecast for 6 months (the current month normalised to a full month) and the month-over-month total deltas whose bars open that month's delta report.  
Access: signed-in user.  
Parameters: `by` (query, string, default account)  

**`GET /api/v1/cloudmon/events`** — Audit / activity events across providers (OCI Audit, CloudTrail, Azure Activity Log, GCP admin activity, Linode events): window, account, category (login, iam, network, storage, compute, database), search, minimum severity; `at` (ISO) centres the window on a clock value for the shared time pick.  
Access: signed-in user.  
Parameters: `hours` (query, number, default 24); `account` (query, integer); `category` (query, string); `q` (query, string); `min_severity` (query, integer, default 1); `at` (query, string); `limit` (query, integer, default 300)  

**`GET /api/v1/cloudmon/findings`** — Security findings: RADIS's own (open security groups / lists / firewalls on sensitive ports, public buckets, public databases, access keys > 90 d, no backup policy) and the providers' (GuardDuty, Security Hub, Defender, SCC, Cloud Guard), by status / account / severity, newest first.  
Access: signed-in user.  
Parameters: `status` (query, string, default active); `account` (query, integer); `severity` (query, string); `limit` (query, integer, default 500)  

**`GET /api/v1/cloudmon/flows`** — Network flows at a clock value: the diagram (nodes grouped by service / subnet / instance / tag, edges = bytes in the window coloured by class), the flow table (filters, `q` matches src / dst / port / action), the drill-down-by- time list (reject bursts, unexpected egress, CLOUD-* alerts and large transfers in the window) and the day's activity profile per minute (bytes, rejects) that the slider draws. `at` is shared with Identity, WAF and APM drill-downs through ?at=. Networks seen are listed for the picker.  
Access: signed-in user.  
Parameters: `account` (query, integer); `network` (query, string); `at` (query, string) — ISO clock value (default now); `window` (query, integer, default 5) — minutes: 1 | 5 | 15 | 60; `group_by` (query, string, default service); `tag` (query, string); `show` (query, string, default all); `q` (query, string); `limit` (query, integer, default 300); `tz_offset` (query, integer, default 0) — the console's UTC offset in minutes (east positive) — the day profile is built on that local day  

**`GET /api/v1/cloudmon/flows/export.csv`** — The flow table of the window as CSV.  
Access: signed-in user.  
Parameters: `account` (query, integer); `at` (query, string); `window` (query, integer, default 5)  

**`GET /api/v1/cloudmon/inventory`** — The inventory: every resource of every account with type, provider / region, state, tags and the latest CPU (instances and databases, last 30 min). Filters: search (name, id, tag), provider, type, region, account; gone resources are hidden unless include_gone.  
Access: signed-in user.  
Parameters: `q` (query, string); `provider` (query, string); `type` (query, string); `region` (query, string); `account` (query, integer); `include_gone` (query, boolean, default False); `limit` (query, integer, default 500)  

**`GET /api/v1/cloudmon/network`** — v9.8.0: network use per cloud account (OCI tenancy, AWS account, Azure subscription, GCP project, Linode account) for `range` 24h | 7d | 30d. Per account: `in_bytes` / `out_bytes` - the bytes received and sent by all its instances' network interfaces (the stored 5-minute points of net_in_bytes / net_out_bytes, summed), the average and peak rate in bit/s (peak = the busiest bucket, with its time), the number of instances that reported, `lb_bytes` through its load balancers, and the five instances that moved most. `external` is the part to and from the Internet: from the flow logs when the account collects them (`source: flow_logs`: ingress = accepted flows from a public to a private address, egress = private to public), for Linode the interface counters themselves (`source: public_interface`: Linode reports its public IPv4 traffic), otherwise null with `source: none` - interface counters cannot tell Internet traffic from traffic inside the network. `totals` adds the accounts up; `series` is the same per time bucket (`buckets`, `in`, `out`, and `by_account`). `account` narrows it to one account. An account without stored network points is listed with zeros and `has_data: false`.  
Access: signed-in user.  
Parameters: `range` (query, string, default 24h); `account` (query, integer) — account id  

**`GET /api/v1/cloudmon/overview`** — Header KPIs: accounts by status, resources by provider / type, running instances, fleet CPU average and instances over 80% (last 15 min), open findings by severity, month-to-date cost with a linear forecast and the change against last month, alerts of the CLOUD-* rules in the last 24 h.  
Access: signed-in user.  

**`GET /api/v1/cloudmon/resources/{rid}`** — One resource for the drill-down: attributes, the latest value of every metric it carries (last 2 h), related audit events (30 d), CLOUD-* alerts naming it, month-to-date cost of the resource (when the provider's cost API groups by resource) and the RADIS database credential / agent matched by host (link to Database health / APM).  
Access: signed-in user.  
Parameters: `rid` (path, integer)  

**`GET /api/v1/cloudmon/resources/{rid}/logs`** — Live logs of a managed service from the provider's log API — RDS DescribeDBLogFiles + DownloadDBLogFilePortion, OCI Logging search, Azure Monitor diagnostics (Log Analytics query), Cloud Logging entries:list, Linode events — filtered by search (regex), level and time range; `source` picks the log stream the answer lists. Live tail = the console calling this every few seconds with the last timestamp. Says what to enable when the service has no log API configured.  
Access: signed-in user.  
Parameters: `rid` (path, integer); `q` (query, string); `level` (query, string); `hours` (query, number, default 1); `source` (query, string); `limit` (query, integer, default 200)  

**`GET /api/v1/cloudmon/resources/{rid}/series`** — Bucketed series of one resource's metrics (date_trunc in SQL; step auto from the window: 5m ≤ 6 h, 15m ≤ 2 d, 1h ≤ 14 d, 6h ≤ 120 d, else 1d) with a linear forecast on each series (same fit as Database health → Trends).  
Access: signed-in user.  
Parameters: `rid` (path, integer); `metrics` (query, string) — comma-separated normalised names; default: all of the type; `hours` (query, number, default 24); `step` (query, string); `agg` (query, string, default avg)  

**`GET /api/v1/cloudmon/services`** — The Managed databases & services tab: databases (engine, CPU, connections vs limit, storage %, replica lag, backup age, status), caches, queues, load balancers, Kubernetes clusters and functions with their latest KPIs (last 30 min), a derived status (ok / storage / replica lag / backends / backlog / errors / pods) and the RADIS database credential link when one matches the endpoint.  
Access: signed-in user.  
Parameters: `kind` (query, string); `provider` (query, string); `account` (query, integer)  

**`GET /api/v1/cloudmon/status`** — The collector loop: passes, errors, last loop time and accounts currently syncing.  
Access: signed-in user.  

**`GET /api/v1/cloudmon/trends`** — The Trends tab: tiles (spend growth %/month + 6-month projection, compute footprint now → 1 y, storage growth + date 90% of the quota is reached, peak-CPU slope + date it crosses 80%), charts with dashed forecast (monthly spend by group, resources over time from first/last seen, fleet CPU avg / p95) and the Insights list derived from the fits (each convertible into CLOUD-CAPACITY-FORECAST). Storage quota per account comes from config.storage_quota_tb.  
Access: signed-in user.  
Parameters: `range` (query, string, default 90d); `scope` (query, integer) — account id; `group_by` (query, string, default provider)  

### Kubernetes

**`GET /api/v1/k8s/clusters`** — Lists the monitored clusters: name, mode (api | agent | both), API server, credential hint (never the token, key or kubeconfig), TLS verify, proxy, namespaces, Kubernetes version, sync / test outcome, metrics API status, the kinds the token may not list, and per-cluster stats (nodes ready / total, pods by phase, crash-looping pods, workloads, warnings in the last hour, node agents named <cluster>-<node> and how many reported in 5 min).  
Access: signed-in user.  

**`POST /api/v1/k8s/clusters`** — Adds a cluster. `name` is a DNS label (node agents name themselves <name>-<nodeName>). mode api / both needs API access: auth_kind "token" (api_server + service-account bearer token + optional CA PEM) or "kubeconfig" (the file text + context; exec / auth-provider plugins and file references are refused with the reason). TLS verification is on unless verify_tls=false; optional http(s) proxy; namespaces limits what is read (empty = all). Secrets are Fernet-encrypted, never returned or logged. Admin only, audited; 409 for a duplicate name.  
Access: admin or analyst.  
Parameters: body: `name`: string; `mode?`: string; `auth_kind?`: string; `api_server?`: string; `ca_pem?`: string; `token?`: string; `kubeconfig?`: string; `context?`: string; `verify_tls?`: boolean; `proxy_url?`: string; `namespaces?`: string[]; `enabled?`: boolean  

**`DELETE /api/v1/k8s/clusters/{cid}`** — Deletes a cluster and everything collected for it (objects, events, metrics). Node agents are not removed (delete the DaemonSet in the cluster, then remove the agents on the Agents page). Admin only, audited.  
Access: admin or analyst.  
Parameters: `cid` (path, integer)  

**`PATCH /api/v1/k8s/clusters/{cid}`** — Edits a cluster: name, mode, API server, token / kubeconfig (blank keeps the stored secret), CA, TLS verify, proxy, namespaces, enabled. Changing the server or credentials resets the collector cursors. Admin only, audited.  
Access: admin or analyst.  
Parameters: `cid` (path, integer); body: `name?`: string; `mode?`: string; `auth_kind?`: string; `api_server?`: string; `ca_pem?`: string; `token?`: string; `kubeconfig?`: string; `context?`: string; `verify_tls?`: boolean; `proxy_url?`: string; `namespaces?`: string[]; `enabled?`: boolean  

**`POST /api/v1/k8s/clusters/{cid}/actions`** — Runs one operator action against the cluster: delete_pod (its controller recreates it = restart), rollout_restart (Deployment / StatefulSet / DaemonSet), scale (Deployment / StatefulSet, replicas 0–500), cordon / uncordon (Node). `confirm` must repeat the object name (the console's in-page confirmation). Needs an admin or analyst with write access to Kubernetes, API mode, and the operator ClusterRole on the cluster's service account (a 403 from the cluster says so). Audited with the outcome; the next pass refreshes the inventory.  
Access: signed-in user.  
Parameters: `cid` (path, integer); body: `action`: string; `kind?`: string; `namespace?`: string; `name`: string; `replicas?`: integer; `confirm`: string  

**`GET /api/v1/k8s/clusters/{cid}/agents`** — Node agents of the cluster (agents named <cluster>-<nodeName> by the DaemonSet) with status, last contact and version, and how many containers each reports (when the Containers area's inventory is present).  
Access: signed-in user.  
Parameters: `cid` (path, integer)  

**`GET /api/v1/k8s/clusters/{cid}/events`** — Kubernetes events stored by the collector (newest first): time, type, reason, object (kind / namespace / name), message, count, source. `at` (ISO) ends the window at that clock value instead of now.  
Access: signed-in user.  
Parameters: `cid` (path, integer); `hours` (query, number, default 24); `type` (query, string); `namespace` (query, string); `kind` (query, string); `name` (query, string); `reason` (query, string); `q` (query, string); `at` (query, string); `limit` (query, integer, default 500)  

**`GET /api/v1/k8s/clusters/{cid}/nodes`** — Nodes: ready, roles, kubelet version, OS / kernel / runtime, internal IP, allocatable CPU / memory, current usage (metrics.k8s.io), pods scheduled, cordoned, pressure conditions, taints, and the node agent (<cluster>-<node>) with its last contact. In agent mode the list comes from the node agents.  
Access: signed-in user.  
Parameters: `cid` (path, integer)  

**`GET /api/v1/k8s/clusters/{cid}/overview`** — One cluster at a glance: nodes (ready, not ready, cordoned), pods by phase, crash-looping / pending pods, workloads that are not healthy, the pods with most restarts, CPU / memory per namespace (metrics.k8s.io, last 10 min), the latest Warning events, K8S-* alerts of the last 24 h, node agents. Empty parts say what to enable.  
Access: signed-in user.  
Parameters: `cid` (path, integer)  

**`GET /api/v1/k8s/clusters/{cid}/pods`** — Pods with status (like kubectl), ready containers, restarts, node, pod IP, age, workload, CPU / memory (last 10 min) and whether a node agent runs on its node. Filters: namespace, status (a status word, a phase, or "problem" = not running / completed or not all containers ready), node, workload ("Kind/name"), q (name, image, IP). In agent mode the pods come from the node agents' container inventory.  
Access: signed-in user.  
Parameters: `cid` (path, integer); `namespace` (query, string); `status` (query, string); `node` (query, string); `workload` (query, string); `q` (query, string); `limit` (query, integer, default 500)  

**`GET /api/v1/k8s/clusters/{cid}/pods/{ns}/{name}`** — Pod drill-down: status, node, IPs, QoS, owner workload, per container image, state, restarts, last termination reason / exit code, requests / limits vs current usage (metrics.k8s.io), the pod's events, related K8S-* alerts, the node agent of its node and the link parameters for the Containers page (/app/containers?k8s_cluster=&namespace=&pod=).  
Access: signed-in user.  
Parameters: `cid` (path, integer); `ns` (path, string); `name` (path, string)  

**`GET /api/v1/k8s/clusters/{cid}/pods/{ns}/{name}/logs`** — Live container logs from the API server (pods/{name}/log with container, tailLines ≤ 5000, sinceSeconds, previous for the last terminated container, timestamps; at most 2 MB). `q` filters lines (regex, or plain text when not a valid regex); `download=1` answers text/plain as a file. `follow=1` marks the console's polling (not audited each time). Needs API mode — the node agent's container logs are on the Containers page.  
Access: signed-in user.  
Parameters: `cid` (path, integer); `ns` (path, string); `name` (path, string); `container` (query, string); `tail` (query, integer, default 500); `since` (query, integer); `previous` (query, boolean, default False); `q` (query, string); `download` (query, boolean, default False); `follow` (query, boolean, default False)  

**`GET /api/v1/k8s/clusters/{cid}/pods/{ns}/{name}/yaml`** — The pod as YAML, read-only: fetched live from the API server, managedFields and the last-applied annotation removed, env values whose names look secret (password, token, key …) replaced by "(redacted)". Without API access the stored summary is shown instead (source = "inventory").  
Access: signed-in user.  
Parameters: `cid` (path, integer); `ns` (path, string); `name` (path, string)  

**`GET /api/v1/k8s/clusters/{cid}/security`** — Posture findings from the inventory: privileged containers, hostPath mounts, host network / PID, cluster-admin bound to non-system subjects, namespaces without NetworkPolicy, containers without memory limit, mutable image tags, containers that may run as root. Namespaces in K8S-PRIVILEGED-POD's ignore_namespaces are low severity. Also lists the kinds the token may not read (the findings are incomplete without them).  
Access: signed-in user.  
Parameters: `cid` (path, integer)  

**`GET /api/v1/k8s/clusters/{cid}/series`** — Bucketed series from k8s_metrics for one object (scope + namespace / name / container): the average per bucket (1 min ≤ 6 h, 5 min ≤ 48 h, 1 h beyond). Metric names: cpu_cores, memory_bytes, cpu_percent, memory_percent, pods_running, pods_pending, pods_failed, pods_crashloop, restarts, nodes_ready, nodes_total.  
Access: signed-in user.  
Parameters: `cid` (path, integer); `scope` (query, string, default cluster); `namespace` (query, string); `name` (query, string); `container` (query, string); `metrics` (query, string, default cpu_cores,memory_bytes); `hours` (query, number, default 6)  

**`GET /api/v1/k8s/clusters/{cid}/servicemap`** — The service map at a clock value (`at`, ISO; default 5 min ago) over `window` minutes: Ingress → Service → workload from the API inventory (EndpointSlices), plus observed flows between workloads, services, nodes and external addresses from the node agents' network events (pod IPs / cluster IPs mapped to workloads). Also the flow table, the per-minute activity of the day (for the clock) and the days that have flows.  
Access: signed-in user.  
Parameters: `cid` (path, integer); `at` (query, string); `window` (query, integer, default 5); `namespace` (query, string); `tz_offset` (query, integer, default 0)  

**`GET /api/v1/k8s/clusters/{cid}/services`** — Services (type, cluster IP, external IPs / load-balancer addresses, ports, selector, endpoints ready / total from EndpointSlices), Ingresses (class, hosts, paths → service:port, TLS hosts, addresses) and NetworkPolicies.  
Access: signed-in user.  
Parameters: `cid` (path, integer); `namespace` (query, string); `q` (query, string)  

**`POST /api/v1/k8s/clusters/{cid}/sync`** — Runs the API feeds now (inventory, events, metrics; default all) and returns the counts and notes. Admin or analyst, audited.  
Access: signed-in user.  
Parameters: `cid` (path, integer); body: SyncIn  

**`POST /api/v1/k8s/clusters/{cid}/test`** — Checks API access: GET /version, one SelfSubjectAccessReview per permission the monitoring needs (read set), the operator set (delete pods, restart / scale, cordon) and `list secrets` (must be denied for a read-only account), the SelfSubjectRulesReview of the first namespace, and metrics.k8s.io discovery. A failure is a 200 with ok=false and the reason (401, TLS, unreachable …). Admin only, audited.  
Access: admin or analyst.  
Parameters: `cid` (path, integer)  

**`GET /api/v1/k8s/clusters/{cid}/workloads`** — Deployments, StatefulSets, DaemonSets, Jobs and CronJobs: replicas desired / ready / available, images, age, restarts and pods (summed over the pods they own, through ReplicaSets / Jobs), a status word (healthy, degraded, unavailable, completed, failed, suspended); plus HPAs and PVCs of the same namespace filter.  
Access: signed-in user.  
Parameters: `cid` (path, integer); `kind` (query, string); `namespace` (query, string); `q` (query, string)  

**`GET /api/v1/k8s/help`** — What to prepare in the cluster: the read-only ClusterRole YAML (get/list/watch on nodes, namespaces, pods, pods/log, services, endpoints / endpointslices, workloads, jobs, cronjobs, events, ingresses, networkpolicies, HPAs, PVCs / PVs, clusterrolebindings for posture, metrics.k8s.io — never Secrets) with a ServiceAccount and a token Secret, the optional operator ClusterRole for actions, shell-labelled kubectl commands (Linux - bash and Windows - PowerShell), notes for OKE / EKS / AKS / GKE / self-managed, the permission checks Test runs.  
Access: signed-in user.  

**`GET /api/v1/k8s/help/{which}.yaml`** — Downloads guardlynx-k8s-readonly.yaml or guardlynx-k8s-operator.yaml.  
Access: signed-in user.  
Parameters: `which` (path, string)  

**`POST /api/v1/k8s/kubeconfig/contexts`** — Parses an uploaded kubeconfig and lists its contexts (name, cluster, server, user, namespace, auth kind, whether RADIS can use it and why not). Nothing is stored and no secret is returned. Admin only.  
Access: admin or analyst.  
Parameters: body: `kubeconfig`: string  

**`GET /api/v1/k8s/status`** — The collector loop: passes, errors, last loop time, clusters syncing, last retention run.  
Access: signed-in user.  

### Dashboards

**`GET /api/v1/dashboards`** — Lists my dashboards and the shared ones (name, owner, tags, refresh, panel count, version, can_edit, is_home). On the first visit the starter dashboards ("Cloud overview", "Agents overview", "WAF overview", "Database health") are generated for the sources that really have data — never from sample data — and marked `starter`.  
Access: signed-in user.  

**`POST /api/v1/dashboards`** — Creates a dashboard owned by the caller (shared when `shared`); the document is validated (panel types, layout within 12 columns, variables, refresh, time range). Audited.  
Access: signed-in user.  
Parameters: body: `name`: string; `description?`: string; `shared?`: boolean; `panels?`: any[]; `layout?`: any[]; `variables?`: any[]; `refresh?`: string; `time_range?`: object; `tags?`: any[]; `message?`: string  

**`GET /api/v1/dashboards/home`** — My home dashboard id (null when none is set).  
Access: signed-in user.  

**`POST /api/v1/dashboards/import`** — Imports a RADIS dashboard JSON (the export format) as a new private dashboard; the document is validated the same way as a save. Unknown panel types are refused with their names.  
Access: signed-in user.  
Parameters: body: `document`: object; `name?`: string  

**`POST /api/v1/dashboards/query`** — Executes panel queries: {range | last, step (auto), max_points, variables, queries: [{ref, source, metric, filters, group_by, agg, limit, legend}]} → {results: {ref: {series: [{name, labels, points}], unit, step}}}. Bucketing happens in SQL (date_trunc floored to the step), the step is widened so no series exceeds max_points, results are cached 10 s. The `sql` source (read-only, whitelisted tables, 10 s timeout) is admin only; a query error is returned per ref, not as a failure of the whole request.  
Access: admin or analyst.  
Parameters: body: `range?`: object; `last?`: string; `step?`: string; `max_points?`: integer; `variables?`: object; `queries`: any[]  

**`GET /api/v1/dashboards/sources`** — The data-source catalogue for the query builder: sources → metrics (with units) → filter keys and group-bys, plus the selectable values read from the live schema (accounts, regions, resources, agents, groups, engines + services, WAF sites, rule ids). Advanced SQL lists its whitelisted tables (admin only).  
Access: admin or analyst.  

**`DELETE /api/v1/dashboards/{did}`** — Deletes a dashboard and its versions (owner or admin). Audited.  
Access: signed-in user.  
Parameters: `did` (path, integer)  

**`GET /api/v1/dashboards/{did}`** — One dashboard with its panels, layout and variables (mine or shared).  
Access: signed-in user.  
Parameters: `did` (path, integer)  

**`PUT /api/v1/dashboards/{did}`** — Saves a dashboard (Save in the editor): the whole document replaces the stored one, version + 1, the previous document kept in the versions list (last 10). Owner or admin (analysts may edit the starter dashboards). Audited.  
Access: admin or analyst.  
Parameters: `did` (path, integer); body: `name`: string; `description?`: string; `shared?`: boolean; `panels?`: any[]; `layout?`: any[]; `variables?`: any[]; `refresh?`: string; `time_range?`: object; `tags?`: any[]; `message?`: string  

**`POST /api/v1/dashboards/{did}/duplicate`** — Copies a dashboard into a private one owned by the caller ("<name> (copy)").  
Access: signed-in user.  
Parameters: `did` (path, integer)  

**`GET /api/v1/dashboards/{did}/export`** — The dashboard as a JSON file ({"guardlynx_dashboard": 1, name, panels, layout, variables, refresh, time_range, tags}).  
Access: signed-in user.  
Parameters: `did` (path, integer)  

**`PUT /api/v1/dashboards/{did}/home`** — Makes a dashboard my home (opened by /app/dashboards without an id).  
Access: signed-in user.  
Parameters: `did` (path, integer)  

**`DELETE /api/v1/dashboards/{did}/panels/{pid}/alert`** — Removes the panel's entry from DASHBOARD-THRESHOLD. Admin or analyst. Audited.  
Access: admin.  
Parameters: `did` (path, integer); `pid` (path, string)  

**`POST /api/v1/dashboards/{did}/panels/{pid}/alert`** — Turns a panel threshold into an alert: the panel's query and condition are added to the DASHBOARD-THRESHOLD rule (params.panels), evaluated by the detection engine every sweep — the alert fires when every bucket of a series in the last `for_minutes` satisfies `op value`. Admin or analyst. Audited.  
Access: admin or analyst.  
Parameters: `did` (path, integer); `pid` (path, string); body: `op`: string; `value`: number; `for_minutes?`: integer; `severity?`: integer; `name?`: string  

**`GET /api/v1/dashboards/{did}/versions`** — The last 10 saved versions (version, message, saved by / at, panel count).  
Access: signed-in user.  
Parameters: `did` (path, integer)  

**`POST /api/v1/dashboards/{did}/versions/{ver}/restore`** — Restores a saved version as a new version (nothing is lost). Owner or admin. Audited.  
Access: signed-in user.  
Parameters: `did` (path, integer); `ver` (path, integer)  

### Antivirus

**`GET /api/v1/av/agent/{agent_name}`** — For the agent page: the enabled connectors that cover this agent (with how the host is matched and their capabilities, so the console knows which can isolate / scan) and the agent's latest 50 antivirus detections.  
Access: signed-in user.  
Parameters: `agent_name` (path, string)  

**`GET /api/v1/av/connectors`** — Antivirus connectors with their state (ok / warn / error / off), credential hint (never the credentials), capabilities, last test / sync, last error and the number of detections synced.  
Access: signed-in user.  

**`POST /api/v1/av/connectors`** — Adds a connector. Credentials are encrypted with CRED_ENC_KEY; `config` holds the non-secret options (region / base URL, push_blocks — default on — and sync_minutes, default 10). Admin only. 400 for an unknown vendor, a missing credential or a bad option, 409 when the name exists.  
Access: admin or analyst.  
Parameters: body: `vendor`: string; `name`: string; `credentials?`: object; `config?`: object; `enabled?`: boolean  

**`DELETE /api/v1/av/connectors/{cid}`** — Deletes a connector with its stored credentials, synced detections, host mappings and push results. Indicators already pushed to the vendor are NOT removed (use /av/unpush first). Admin only.  
Access: admin or analyst.  
Parameters: `cid` (path, integer)  

**`PATCH /api/v1/av/connectors/{cid}`** — Renames, replaces credentials (fields left empty keep their stored value), changes options or enables / disables a connector. Admin only. 404 when unknown.  
Access: admin or analyst.  
Parameters: `cid` (path, integer); body: `name?`: string; `credentials?`: object; `config?`: object; `enabled?`: boolean  

**`POST /api/v1/av/connectors/{cid}/exclusions`** — Adds (or removes with `remove`) an antivirus exclusion — Defender endpoint agents: a path, a process (name.exe) or an extension (.ext) on the chosen agent. Admin only (an exclusion weakens protection); audited. 501 for vendors whose API has no exclusions.  
Access: admin or analyst.  
Parameters: `cid` (path, integer); body: `agent_name?`: string; `path`: string; `remove?`: boolean  

**`GET /api/v1/av/connectors/{cid}/hosts`** — The vendor's host inventory (id, hostname, MAC, IPs, OS, last seen, isolated) each matched to a RADIS-Agent by manual map, hostname or MAC — the mapping table on the Antivirus section.  
Access: signed-in user.  
Parameters: `cid` (path, integer)  

**`POST /api/v1/av/connectors/{cid}/isolate`** — Isolates the agent's host at the vendor (MDE isolate, Falcon contain, SentinelOne network disconnect, Vision One isolate, Sophos isolation) or releases it with `release: true`. The host is found by manual map, hostname or MAC; needs `confirm: true`. Admin or analyst; audited. 404 when the vendor has no such host, 501 when the vendor cannot isolate (Defender endpoint agents, Kaspersky, ESET — with the reason).  
Access: signed-in user.  
Parameters: `cid` (path, integer); body: `agent_name`: string; `note?`: string; `release?`: boolean; `confirm?`: boolean — must be true: isolation cuts the machine off the network; `path?`: string  

**`GET /api/v1/av/connectors/{cid}/policies`** — Policies / protection status at the vendor (Defender endpoint agents: per-agent Get-MpComputerStatus + Get-MpPreference — real-time protection, signatures, exclusions, PUA, cloud protection). 501 when the vendor's API does not expose policies.  
Access: signed-in user.  
Parameters: `cid` (path, integer)  

**`GET /api/v1/av/connectors/{cid}/quarantine`** — Quarantined items (Defender endpoint agents: Get-MpThreatDetection rows in state Quarantined). 501 when the vendor's API does not expose the quarantine.  
Access: signed-in user.  
Parameters: `cid` (path, integer); `agent_name` (query, string)  

**`POST /api/v1/av/connectors/{cid}/scan`** — Starts an antivirus scan on the agent's host (Defender endpoint agents: Start-MpScan quick / full, or a custom scan of `path`; MDE runAntiVirusScan; Sophos scan; Kaspersky runs the configured task). Admin or analyst; audited. 501 when the vendor has no scan API.  
Access: signed-in user.  
Parameters: `cid` (path, integer); body: `agent_name`: string; `note?`: string; `release?`: boolean; `confirm?`: boolean — must be true: isolation cuts the machine off the network; `path?`: string  

**`POST /api/v1/av/connectors/{cid}/sync`** — Reads the vendor's detections since the last sync (first time: last 7 days) into av_detections, matches hosts to agents and raises AV-DETECTION alerts (dedup per host / hash). Admin or analyst.  
Access: signed-in user.  
Parameters: `cid` (path, integer)  

**`POST /api/v1/av/connectors/{cid}/test`** — Authenticates against the vendor with the stored credentials and makes one harmless read (hosts / endpoints / machines). Stores the result; returns ok=false with the vendor's error text when it fails (never the credentials). Admin only.  
Access: admin or analyst.  
Parameters: `cid` (path, integer)  

**`POST /api/v1/av/connectors/{cid}/threat-action`** — Defender endpoint agents only: sets the default action for a Defender threat id (Add-MpPreference -ThreatIDDefaultAction_*) and, with `remediate`, runs Remove-MpThreat now. Admin or analyst; audited. 501 for other vendors.  
Access: signed-in user.  
Parameters: `cid` (path, integer); body: `agent_name`: string; `threat_id`: string; `action`: string — clean | quarantine | remove | allow | block | noaction; `remediate?`: boolean  

**`GET /api/v1/av/detections`** — Synced antivirus detections (newest first, paginated): vendor, host and the matched RADIS-Agent, user, file, sha256 / sha1, threat, severity (1-5), action the AV took, vendor status, time. Filters: connector, vendor, agent, host, minimum severity, free text (threat / file / host / user / hash), hours.  
Access: signed-in user.  
Parameters: `connector_id` (query, integer); `vendor` (query, string); `agent_name` (query, string); `host` (query, string); `severity` (query, integer); `q` (query, string); `hours` (query, integer, default 168); `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`GET /api/v1/av/hosts/map`** — Manual AV host → RADIS-Agent mappings (used before the automatic hostname / MAC match).  
Access: signed-in user.  

**`PUT /api/v1/av/hosts/map`** — Maps a vendor host id to a RADIS-Agent (replaces an existing mapping of that host). Detections already synced for that host are re-attributed to the agent. Admin or analyst; audited. 404 for an unknown connector or agent.  
Access: signed-in user.  
Parameters: body: `connector_id`: integer; `av_host_id`: string; `av_hostname?`: string; `agent_name`: string  

**`DELETE /api/v1/av/hosts/map/{mid}`** — Removes a manual mapping (the automatic hostname / MAC match applies again). Admin or analyst; audited.  
Access: signed-in user.  
Parameters: `mid` (path, integer)  

**`POST /api/v1/av/push`** — Pushes an indicator (sha256, IP, domain or URL) to the antivirus connectors now and waits for the results — every enabled connector that supports the kind, or only `connector_ids` (then push_blocks is ignored). Blocks made in RADIS are pushed automatically; this is the manual / retry path. Admin or analyst; audited. Each result says ok, the vendor reference or the error / unsupported reason.  
Access: signed-in user.  
Parameters: body: `kind`: string — hash | ip | domain | url; `value`: string; `note?`: string; `connector_ids?`: integer[]  

**`GET /api/v1/av/push-results`** — Per-connector result of one pushed indicator: ok / failed (vendor error) / unsupported (reason), the vendor reference, when, and whether it is still active (not removed).  
Access: signed-in user.  
Parameters: `kind` (query, string, required); `value` (query, string, required)  

**`POST /api/v1/av/unpush`** — Removes an indicator RADIS pushed from every connector that holds it (vendors with the `unblock` capability; the others keep it and say so). Admin or analyst; audited.  
Access: signed-in user.  
Parameters: body: `kind`: string — hash | ip | domain | url; `value`: string; `note?`: string; `connector_ids?`: integer[]  

**`GET /api/v1/av/vendors`** — Supported antivirus / EDR vendors: for each the credential fields (which are secret), the non-secret options, the capabilities RADIS can drive (detections, block hash / IP / domain / URL, remove indicators, isolate, scan, quarantine, exclusions, policies, hosts), what the vendor's documented API does NOT offer and why, what the customer must prepare (API client, scopes) and the documentation link.  
Access: signed-in user.  

### Agent updates

**`GET /api/v1/agent-releases`** — Every agent release on the server, newest first: id, os (linux | windows), version, file name, sha256, size, min_from_version, notes, source (bundled = shipped with the server, upload), uploaded_by / uploaded_at, is_current (the release "Update available" and batches use for that OS) and `present` (the file still exists on disk). `bundled` says how the server read the bundled linux_agent's version at start (or why it could not).  
Access: signed-in user.  

**`GET /api/v1/agent-releases/fleet`** — Agent versions across the fleet: total, outdated (older than the current release of their OS), up_to_date, unknown (agents that never reported a version — older than 9.1), outdated_agents (names), by_os ({linux: [{version, count}], windows: [...]}) and current (the current release per OS).  
Access: signed-in user.  

**`GET /api/v1/agent-releases/latest`** — The current release per OS ({linux: {...}, windows: {...}}; an OS without a release is absent), or only the one for `os`.  
Access: signed-in user.  
Parameters: `os` (query, string)  

**`POST /api/v1/agent-releases/upload`** — Admin: upload an agent build (multipart `file`, ≤ 200 MB; `os` windows (default) or linux). The version comes from `version_file` (the version.txt build-and-install.ps1 writes next to the exe) or the `version` field; the file must be a PE (MZ) / ELF binary; sha256 and size are computed here and the file stored under src/binaries/releases/<os>/<version>/ on the server. `set_current` (default true) makes it the release agents are upgraded to and copies it to src/binaries/<file> (what installs download). 409 when that os+version already exists. Audited.  
Access: admin or analyst.  

**`DELETE /api/v1/agent-releases/{rid}`** — Admin: delete a release and its file. Refused (409) for the current release of an OS (unless its file is missing), for the bundled linux_agent and while a queued or running job uses it. Audited.  
Access: admin or analyst.  
Parameters: `rid` (path, integer)  

**`POST /api/v1/agent-releases/{rid}/current`** — Admin: make this release the current one for its OS (the one agents are upgraded to and new installs download) and copy it to src/binaries/<file>. Audited.  
Access: admin or analyst.  
Parameters: `rid` (path, integer)  

**`GET /api/v1/agent-releases/{rid}/download`** — The agents download a release binary with the one-time token the server issued for their job (`X-Update-Token` header or `token` query). No login; 403 for a missing, used, expired or wrong-release token; 404 when the file is gone.  
Access: signed-in user.  
Parameters: `rid` (path, integer); `token` (query, string); `x-update-token` (header, string)  

**`GET /api/v1/agent-updates/agents/{name}`** — One agent's upgrade history, newest first (jobs with steps, errors and helper log), its reported version, the current release for its OS, whether an update is available and the last self-update report the agent sent (`update_report`: ok / failed marker, reason, apply.log tail).  
Access: signed-in user.  
Parameters: `name` (path, string); `limit` (query, integer, default 20)  

**`POST /api/v1/agent-updates/agents/{name}/retry`** — Admin: queue the agent again — in its last batch when that is still open, else as a new one-agent batch to the current release. 409 when there is nothing to do (already on the release, no release for its OS, a job still running). Audited.  
Access: admin or analyst.  
Parameters: `name` (path, string)  

**`GET /api/v1/agent-updates/batches`** — Upgrade batches, newest first: id, name, scope, releases, concurrency, stop_after_failures, start_at, state (queued | running | paused | done | cancelled | stopped), counts {total, queued, active, done, failed, rolled_back, offline, skipped, cancelled}, error, created_by/at, started/finished.  
Access: signed-in user.  
Parameters: `limit` (query, integer, default 50)  

**`POST /api/v1/agent-updates/batches`** — Admin: start an upgrade. Scope: `agents` (names) | `group_ids` | `all: true`, optionally limited to one `os`; `release_ids` {linux, windows} (empty = the current release per OS); `concurrency` agents at a time (default 5); `stop_after_failures` (default 3, 0 = never); `start_at` (maintenance window: nothing is sent before); `allow_downgrade`. With `preview: true` nothing is created — the answer is the plan (per agent: os, from → to version, online, skip reason). Agents already on the target version, with no release for their OS or newer than it are skipped. Audited; the loop sends `agent_update` to online agents, offline ones wait up to 24 h.  
Access: admin or analyst.  
Parameters: body: `name?`: string; `agents?`: string[]; `group_ids?`: integer[]; `all?`: boolean; `os?`: string; `release_ids?`: object; `concurrency?`: integer; `stop_after_failures?`: integer; `start_at?`: string; `allow_downgrade?`: boolean; `preview?`: boolean  

**`GET /api/v1/agent-updates/batches/{bid}`** — One batch with its jobs: per agent the state, every step the agent reported ({t, step, detail}), the error, the helper's apply.log tail (`helper_log`, why a rollback happened), attempts and elapsed seconds. Poll this (5 s) for live progress.  
Access: signed-in user.  
Parameters: `bid` (path, integer)  

**`POST /api/v1/agent-updates/batches/{bid}/{action}`** — Admin: `pause` (stop sending; running agents finish), `resume`, or `cancel` (queued agents are cancelled, agents already installing finish and are still verified). 409 when the batch is not in a state that allows it. Audited.  
Access: admin or analyst.  
Parameters: `bid` (path, integer); `action` (path, string)  

**`POST /api/v1/agent-updates/jobs/{job_id}/fetch-log`** — Ask the agent of this job for its current self-update status and apply.log tail (`agent_update_status`, 20 s) and store the log on the job (v9.2.1). Returns the agent's answer; 404 unknown job, 409 when the agent did not answer or is older than 9.1.1 (no such command).  
Access: signed-in user.  
Parameters: `job_id` (path, integer)  

**`GET /api/v1/agent-updates/jobs/{job_id}/log`** — The complete log of one upgrade job as plain text (v9.2.1): header, every server- and agent-side step in order (token issued, command sent, binary fetched, the agent's raw answer, its progress events, rollback / verification), the helper's apply.log and the agent's last update report. 404 for an unknown job. `Content-Disposition` names the file for a download.  
Access: signed-in user.  
Parameters: `job_id` (path, integer)  

**`GET /api/v1/agent-updates/transport`** — v9.26.0 - how the agents are connected to the broker. Returns `enabled` (new agents are installed encrypted), `port` (the TLS port), `plain_port`, `ca_present`, `problem` (why encryption is not handed out although it is switched on, else null), `certificate` {found, source, names, not_after, error} of the broker's TLS listener, `agents` [{agent_name, host_name, os, agent_version, online, transport ("tls" | "plain" | null = not reported), can_switch, last_seen_at}], `counts` {total, encrypted, plain, unknown, online_not_encrypted, need_update} and `min_agent_version` (the first agent that can be switched from the console). Limited to the agents the caller may see.  
Access: signed-in user.  

**`POST /api/v1/agent-updates/transport/switch`** — v9.26.0 - moves agents to the encrypted broker port (`encrypted` true, the default) or back to the port without encryption (false). Admin only, audited. `agents` = names; omitted = every agent that is not connected that way yet. Each agent first opens a trial connection with the new settings and changes nothing when it fails, so the answer lists per agent {agent_name, ok, changed, error}, plus sent / ok / failed. 409 when encryption is not set up on this server (run `bash agent-tls.sh enable <address>` there).  
Access: admin or analyst.  
Parameters: body: `agents?`: string[]; `encrypted?`: boolean  

### Identity

**`POST /api/v1/identity/ad/action`** — Runs an account action on a domain controller through its agent: disable / enable / unlock (admin or analyst) or reset_password (admin only; `new_password` ≥ 12 characters, `must_change` sets "change at next logon"; the password is never logged, never returned). `agent_name` picks the DC; otherwise the agent that sent the latest snapshot of `domain` is used. The console confirms in the page before calling. Audited as identity.ad.<action>. 504 when the agent does not answer in 60 s, 502 with the agent's reason when the cmdlet failed.  
Access: admin or analyst.  
Parameters: body: `user`: string; `action`: string; `agent_name?`: string; `domain?`: string; `new_password?`: string; `must_change?`: boolean; `note?`: string  

**`GET /api/v1/identity/ad/events`** — AD Security-log events (ad_events) in the window, newest first, filtered by category (account | group | kerberos | object | policy | dc), user (subject or target, any domain prefix), computer (the DC), event_id, severity and a free-text q over users, group, object, source IP, description and detail. Each item carries the normalised fields and the raw EventData under `detail`.  
Access: signed-in user.  
Parameters: `domain` (query, string); `hours` (query, integer, default 24); `at` (query, string); `category` (query, string); `user` (query, string); `computer` (query, string); `event_id` (query, integer); `severity` (query, string); `q` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`GET /api/v1/identity/ad/inventories`** — Snapshot history of a domain, newest first: who collected it, when, the summary counts and the diff against the one before.  
Access: signed-in user.  
Parameters: `domain` (query, string); `limit` (query, integer, default 20)  

**`GET /api/v1/identity/ad/objects`** — Objects of the latest snapshot of the domain: kind user | computer | group | dc | trust | gpo, optionally only those with a given finding (stale, pwd_never_expires, kerberoastable, asrep_roastable, privileged, unsupported_os, …) or a name match.  
Access: signed-in user.  
Parameters: `domain` (query, string); `kind` (query, string); `finding` (query, string); `q` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 100)  

**`GET /api/v1/identity/ad/overview`** — The Active Directory tab: the latest snapshot of `domain` (default: the most recent domain) with its summary and the diff against the previous snapshot; kpis (DCs, healthy / failing / without agent, privileged accounts with the added / removed count, lockouts in the window with the top account, users / computers / groups); dcs (FSMO roles, agent status, replication state: ok / lag with minutes behind / fail, dcdiag on the collecting DC, successful logons in the window); privileged_groups (members, member names, added, removed); risky (stale, never-expiring, AS-REP / Kerberoastable, RC4, reversible, delegation, admins with old passwords, unsupported computers); events_by_category; alerts (AD-* rules in the window); logons (hourly / 6-hourly / daily successful and failed logons on the DCs). Without a snapshot everything is empty and `inventory` is null — the page then says what to install.  
Access: signed-in user.  
Parameters: `domain` (query, string); `hours` (query, integer, default 24); `at` (query, string)  

**`GET /api/v1/identity/entity/{name}`** — User / computer drill-down: the object from the latest snapshot (attributes, findings), the privileged groups it is in, one timeline of AD events (as target or subject), Linux PAM events (logins, sudo, su) and Entra sign-ins in the window, logon workstations seen on the DCs, Linux hosts where the account exists / has sudo / has SSH keys, Entra facts (roles, MFA registration when readable, risk) and the alerts naming it. `name` accepts sAMAccountName, DOMAIN\user or a UPN.  
Access: signed-in user.  
Parameters: `name` (path, string); `domain` (query, string); `hours` (query, integer, default 168); `at` (query, string)  

**`GET /api/v1/identity/entra/audit`** — Directory audit entries in the window (activity, category, result, initiated by, targets with modified properties).  
Access: signed-in user.  
Parameters: `connector_id` (query, integer); `hours` (query, integer, default 168); `at` (query, string); `category` (query, string); `q` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`GET /api/v1/identity/entra/connectors`** — Entra ID connectors: tenant, state (ok | warn | error | off), credential hint (never the secret), last test with the per-permission result, last sync and counts, plus the list of Graph permissions the app registration needs.  
Access: signed-in user.  

**`POST /api/v1/identity/entra/connectors`** — Adds an Entra ID connector: tenant id, credentials {client_id, client_secret} (encrypted with CRED_ENC_KEY), config {sync_minutes (2–1440, default 10), signin_hours for the first sync (default 24), graph_url / login_url for sovereign clouds}. Admin only; 409 when the name exists. Press Test afterwards.  
Access: admin or analyst.  
Parameters: body: `name`: string; `tenant_id`: string; `credentials?`: object; `config?`: object; `enabled?`: boolean  

**`DELETE /api/v1/identity/entra/connectors/{cid}`** — Deletes the connector with its synced sign-ins, audit logs and inventories. Admin only.  
Access: admin or analyst.  
Parameters: `cid` (path, integer)  

**`PATCH /api/v1/identity/entra/connectors/{cid}`** — Renames, changes the tenant, replaces credentials (empty fields keep the stored value), changes options or enables / disables the connector. Admin only.  
Access: admin or analyst.  
Parameters: `cid` (path, integer); body: `name?`: string; `tenant_id?`: string; `credentials?`: object; `config?`: object; `enabled?`: boolean  

**`POST /api/v1/identity/entra/connectors/{cid}/sync`** — Syncs now: sign-ins and directory audits since the last sync, the inventory (roles, PIM, risky users, risk detections, CA policies, MFA registration) and evaluates the ENTRA-* rules. Answers the counts, per-source errors and the diff.  
Access: signed-in user.  
Parameters: `cid` (path, integer)  

**`POST /api/v1/identity/entra/connectors/{cid}/test`** — Authenticates with the client credentials and touches every permission (organization, sign-ins, risk detections, risky users, CA policies, PIM): answers {ok, tenant, domains, permissions: {name: ok | error}}; the required ones must be ok. Records last_test / last_test_ok / tenant_domain on the connector. 424 when the test fails.  
Access: signed-in user.  
Parameters: `cid` (path, integer)  

**`GET /api/v1/identity/entra/overview`** — The Entra ID tab for one connector (default: the first): kpis (tenant, state, sync, sign-ins / failed / risky with the risk types, global admins with added-since-last-sync and without-MFA counts, legacy-auth sign-ins and accounts, risky users, risk detections, CA policies), inventory (roles with members / eligible / added / removed, global admins, risky users, risk detections, CA policies), alerts (ENTRA-*), the latest 50 sign-ins.  
Access: signed-in user.  
Parameters: `connector_id` (query, integer); `hours` (query, integer, default 24); `at` (query, string)  

**`GET /api/v1/identity/entra/signins`** — Sign-ins in the window with filters: user (UPN contains), app, risky (medium / high risk or a risk event), legacy (legacy authentication clients), failed, free-text q.  
Access: signed-in user.  
Parameters: `connector_id` (query, integer); `hours` (query, integer, default 24); `at` (query, string); `user` (query, string); `app` (query, string); `risky` (query, boolean); `legacy` (query, boolean); `failed` (query, boolean); `q` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`GET /api/v1/identity/pam/events`** — PAM events in the window, newest first: category (pam_auth | pam_session | sudo | su | passwd | account | config), service (the facility: sshd, sudo, su, cron, login, gdm-password, polkit-1, vsftpd, cockpit …), user (subject or target), source IP, outcome and a free-text q. `detail` carries the facility-specific fields (method, command, tty, duration, diff …).  
Access: signed-in user.  
Parameters: `agent_name` (query, string); `hours` (query, integer, default 24); `at` (query, string); `category` (query, string); `service` (query, string); `user` (query, string); `source_ip` (query, string); `outcome` (query, string); `q` (query, string); `page` (query, integer, default 1); `page_size` (query, integer, default 50)  

**`GET /api/v1/identity/pam/inventory/{agent_name}`** — The host's latest PAM snapshot (findings, account facts with password aging, sudoers grants and groups, authorized_keys per user, last / failed / lastlog, faillock counters, config hashes) with the diff against the previous snapshot, the previous snapshot itself for side-by-side views, and the last 20 config-change events with their unified diffs.  
Access: signed-in user.  
Parameters: `agent_name` (path, string)  

**`GET /api/v1/identity/pam/overview`** — The Linux (PAM) tab: kpis (hosts with data / reporting events, root logins and those from a new source, sudo rule changes, new SSH keys, config changes, failures, locked-out accounts, NOPASSWD rules), facilities (events by PAM service: opened / failed / hosts), hosts (latest snapshot summary, events in the window, agent status, changed since previous snapshot), users and sources (top 15 with failures), alerts (PAM-* in the window) and the hourly success / failure timeline. `agent_name` narrows everything to one host.  
Access: signed-in user.  
Parameters: `agent_name` (query, string); `hours` (query, integer, default 24); `at` (query, string)  

**`GET /api/v1/identity/report`** — The identity report as JSON: domain overview, policy, privileged groups, risky accounts, computers, trusts, GPOs, alerts by rule, Linux PAM posture per host, Entra ID summary. `days` is the alert window.  
Access: signed-in user.  
Parameters: `domain` (query, string); `days` (query, integer, default 30)  

**`GET /api/v1/identity/report.pdf`** — The same report as a PDF (application/pdf, attachment guardlynx-identity-<domain>-<date>.pdf). Schedule it under Administration → Policies → Scheduled reports with report type `identity`.  
Access: signed-in user.  
Parameters: `domain` (query, string); `days` (query, integer, default 30)  

**`GET /api/v1/identity/rules`** — The identity detection rules (AD-*, PAM-*, ENTRA-*) with enabled state, severity, technique and parameters as stored in detection_rules (editable under Administration → Policies).  
Access: signed-in user.  

**`POST /api/v1/identity/scan`** — Runs the snapshot now: kind `ad` sends ad_snapshot to `agent_name` or to every agent that has sent a snapshot of `domain` (all domains when omitted); kind `pam` sends pam_snapshot to `agent_name` or to every Linux agent with a PAM snapshot. Answers per agent {agent, ok, result | error}. Admin or analyst; audited identity.scan.  
Access: signed-in user.  
Parameters: body: `kind?`: string; `agent_name?`: string; `domain?`: string  

**`GET /api/v1/identity/summary`** — Domains seen in the AD snapshots and events (with the agents that feed each: role dc / member_rsat, last inventory, last event), the number of Linux hosts with PAM data (snapshots, events in 24 h), the Entra connectors (state, last sync, counts) and the Windows / Linux agent totals — the page's selector and tab badges.  
Access: signed-in user.  

### Agent installation

**`GET /api/v1/agents/install/addresses`** — Candidate server addresses for agent installs (admin only): PUBLIC_BASE_URL's host, MQTT_PUBLIC_HOST, the host the browser used, this server's non-loopback interface addresses (flagged `container` inside docker — agents cannot reach those), the names on the MQTT TLS certificate (read from the broker's TLS listener, else MQTT_TLS_CERT_FILE / src/infra/certs/server.crt) and the saved addresses. Each item: value, kind (domain|ip), sources [{source, label, detail}], label, saved_id, is_default, loopback, private, container, on_cert (true/false; null when no certificate is known), resolves (server-side DNS; null for IPs), resolved_to, dns_error, warnings and usable. Also returns `recommended` (the saved default, else the best usable candidate), `certificate` {found, source, error, names, not_after}, `mqtt` {host, port, tls} (what enrollment advertises when no address is chosen) and `in_docker`.  
Access: admin.  

**`POST /api/v1/agents/install/addresses`** — Saves a server address for agent installs (admin only, audited). `value` is reduced to its host (scheme, port and path dropped) and must be a valid host name or IP address (422 otherwise); an address already saved is updated (label / default) instead of duplicated. `is_default` makes it the one preselected on the Installation page and clears the flag on every other saved address. Returns the saved row {id, value, label, is_default}.  
Access: admin.  
Parameters: body: `value`: string — host name or IP address (a URL is reduced to its host); `label?`: string; `is_default?`: boolean  

**`DELETE /api/v1/agents/install/addresses/{address_id}`** — Removes a saved address (admin only, audited). Agents already installed with it keep using it — their .env is not touched. 404 for an unknown id.  
Access: admin.  
Parameters: `address_id` (path, integer)  

**`POST /api/v1/agents/install/addresses/{address_id}/default`** — Makes a saved address the default preselected on the Installation page (admin only, audited); every other saved address loses the flag. 404 for an unknown id.  
Access: admin.  
Parameters: `address_id` (path, integer)  

**`GET /api/v1/agents/install/manual-commands`** — Shell-labelled manual commands for the chosen server address (admin only): `uninstall` (the UNINSTALL.md one-liners — they read the server from the machine's own .env and fall back to this address) and `upgrade` (replace the agent binary with the release marked current and restart the service, for agents older than 9.1.1 that cannot upgrade with one click). Each card: id, os (windows|linux), shell (powershell|cmd|bash), label (where to run it, e.g. "Windows - PowerShell (Run as Administrator)"), command (ASCII-only) and what (what it does). 422 when `server` is not a host name or IP address.  
Access: admin.  
Parameters: `server` (query, string) — address picked on the page  

### Monitor credentials

**`GET /api/v1/monitor-credentials`** — Stored monitor credentials, optionally for one agent / engine / technology, newest first. Each item has the form values without any secret, `secrets_set` (which secrets are stored), has_password, password_reentry_required (saved before 9.3 as a one-way hash the agent cannot use), is_active, inspector, last_test (the last Test result: connected, server_version, latency_ms, missing_privileges, checks, error, hint, tested_at, tested_by) and who / when it was saved.  
Access: signed-in user.  
Parameters: `agent_name` (query, string); `engine` (query, string); `technology` (query, string)  

**`POST /api/v1/monitor-credentials`** — Saves a monitor credential for one agent and technology (admins and analysts; audited without secrets). The values are validated against the technology's form (422 with the reason); secrets are Fernet-encrypted. The monitor name must be unique on the agent (409). When the agent has a live inspector for the technology and the credential is active, the monitor is (re)started on the agent: `monitor` {started, reason} says whether that worked — an offline agent does not fail the save. Returns {credential (no secrets), monitor}.  
Access: admin or analyst.  
Parameters: body: `agent_name`: string; `technology`: string — catalog key: oracle, postgresql, mysql, ...; `engine?`: string — engine name the agent reported (jboss / httpd ...); `values?`: object — the technology's form fields, secrets included; `is_active?`: boolean  

**`POST /api/v1/monitor-credentials/restore`** — Starts the agent's active database inspectors that are not running on it now (admins and analysts; audited as monitor.inspector.restore). An agent restart (upgrade, reboot) stops them; RADIS also does this by itself every minute (monitor_creds/keeper.py). Paused inspectors stay paused. Returns {reachable, running, started, failed [{service_name, reason}]}; 404 for an unknown agent; reachable=false when the agent did not answer.  
Access: admin or analyst.  
Parameters: body: `agent_name`: string; `service_name?`: string — one monitor; empty = every active one  

**`GET /api/v1/monitor-credentials/technologies`** — The credential form of every technology the agent can test and monitor: key, label, group, engines (names the agent reports), category, inspector (true = Save starts a live monitor; false = stored, testable, monitored through APM log collection — monitor_note says how), help, fields (key, label, type text|number|password|select|checkbox, required, default, placeholder, help, options, show_if, secret, column) and grants {title, where, lang, text} with {user} / {dbname} placeholders.  
Access: signed-in user.  

**`POST /api/v1/monitor-credentials/test`** — Runs `cred_test` on the agent over MQTT (25 s) with the form's values — before or without saving — and returns what the agent found: connected, server_version, latency_ms, missing_privileges (each with the grant that fixes it), checks [{name, ok, detail}], error (the exact driver / server message) and hint. With `credential_id` (editing), secrets left blank are taken from that stored credential and the result is kept as its last_test. Admins and analysts; audited without secrets. 422 for an invalid form, 404 for an unknown agent / credential, 504 when the agent does not answer (offline).  
Access: admin or analyst.  
Parameters: body: `agent_name`: string; `technology`: string; `engine?`: string; `values?`: object; `credential_id?`: integer — editing: blank secrets are taken from this stored credential  

**`DELETE /api/v1/monitor-credentials/{cred_id}`** — Stops the credential's monitor on the agent (10 s; an offline agent does not block the delete) and deletes the credential (admins and analysts; audited). Health history already collected is kept. Returns {id, name, stopped}. 404 when unknown.  
Access: admin or analyst.  
Parameters: `cred_id` (path, integer)  

**`GET /api/v1/monitor-credentials/{cred_id}`** — One stored monitor credential (same shape as the list items; no secret). 404 when unknown.  
Access: signed-in user.  
Parameters: `cred_id` (path, integer)  

**`PUT /api/v1/monitor-credentials/{cred_id}`** — Edits a stored monitor credential (admins and analysts; audited without secrets). Secrets left blank keep the stored ones; a credential saved before 9.3 needs its password typed again (422 when the technology requires one). Renaming stops the monitor under the old name. The monitor is restarted on the agent with the new values (`monitor` {started, reason}). 404 unknown id, 409 name taken.  
Access: admin or analyst.  
Parameters: `cred_id` (path, integer); body: `agent_name`: string; `technology`: string — catalog key: oracle, postgresql, mysql, ...; `engine?`: string — engine name the agent reported (jboss / httpd ...); `values?`: object — the technology's form fields, secrets included; `is_active?`: boolean  

### Access (RBAC)

**`GET /api/v1/rbac/agents`** — Returns every agent of every organization (super admin only) with id, name, hostname, OS, IP, status and organization id — the list the Organizations tab moves agents from.  
Access: signed-in user.  

**`GET /api/v1/rbac/catalog`** — Returns the permission catalog for the role editor: every module (id = console menu id, label, menu section, whether it holds per-agent data), the levels none/read/write, the built-in roles with their permission matrices and pre-9.3 role tier, and the scope kinds (all, sites, groups, agents).  
Access: signed-in user.  

**`GET /api/v1/rbac/context`** — Returns the signed-in user's own access: role (id, name, built-in key, pre-9.3 tier), whether they are a super admin, the organization they work in (null = all organizations, super admins only), the organizations they can switch to, their raw and effective per-module permissions (effective = after organization / scope limits: modules not yet separated per organization or not filtered by agent scope show as none) and their scope (kind, ids, number of visible agents when limited). Same data as the RBAC fields of GET /me.  
Access: signed-in user.  

**`GET /api/v1/rbac/organizations`** — Returns the organizations the caller can see — every organization for a super admin, otherwise only their own — each with id, name, slug, is_default, settings, created_at/by and counts of users, agents, sites and agent groups (rows without an organization count towards the Default organization).  
Access: signed-in user.  

**`POST /api/v1/rbac/organizations`** — Creates an organization (super admin only) from a name and optional slug (lowercase letters, digits and dashes; derived from the name when omitted) and settings, writes an rbac.org.create audit entry and returns it. The new organization starts empty: move agents into it, or create install commands while working in it, then add its users. 409 when the name or slug is taken, 422 for a bad slug.  
Access: signed-in user.  
Parameters: body: `name`: string; `slug?`: string; `settings?`: object  

**`DELETE /api/v1/rbac/organizations/{oid}`** — Deletes an organization (super admin only) when it holds no users and no agents; its sites and custom roles are deleted with it. Writes an rbac.org.delete audit entry. 400 for the Default organization, 409 while users or agents remain (move or delete them first).  
Access: signed-in user.  
Parameters: `oid` (path, integer)  

**`PUT /api/v1/rbac/organizations/{oid}`** — Renames an organization and/or changes its slug and settings (super admin only), writes an rbac.org.update audit entry and returns it. 404 when missing, 409 when the name or slug is taken.  
Access: signed-in user.  
Parameters: `oid` (path, integer); body: `name`: string; `slug?`: string; `settings?`: object  

**`PUT /api/v1/rbac/organizations/{oid}/agents`** — Moves agents (by id) into an organization (super admin only): their site is cleared, and their group is cleared when the group belongs to another organization. Users scoped to those agents elsewhere stop seeing them. Writes one rbac.org.agents audit entry naming the agents and their previous organizations and returns how many moved. 404 for an unknown organization.  
Access: signed-in user.  
Parameters: `oid` (path, integer); body: `agent_ids`: integer[]  

**`GET /api/v1/rbac/roles`** — Returns the built-in roles followed by the custom roles of the caller's organization (every organization's for a super admin working across all), each with its permission matrix, pre-9.3 tier, whether it is built-in (built-ins cannot be edited — copy them) and how many users hold it.  
Access: signed-in user.  

**`POST /api/v1/rbac/roles`** — Creates a custom role in the caller's organization (a super admin may name org_id) from a name, description and permission matrix {module: none|read|write}; copy_from starts from another role's matrix and the given permissions override it. Its pre-9.3 tier is derived (admin with write on users, analyst with any write, otherwise view_only). Writes an rbac.role.create audit entry. 409 for a duplicate name in the organization, 422 for unknown modules or levels.  
Access: signed-in user.  
Parameters: body: `name`: string; `description?`: string; `permissions?`: object; `copy_from?`: integer; `org_id?`: integer  

**`DELETE /api/v1/rbac/roles/{rid}`** — Deletes a custom role that no user holds and writes an rbac.role.delete audit entry. 400 for a built-in role, 409 while users hold it (give them another role first).  
Access: signed-in user.  
Parameters: `rid` (path, integer)  

**`PUT /api/v1/rbac/roles/{rid}`** — Saves a custom role's name, description and permission matrix (the full matrix; modules left out become none), re-derives its pre-9.3 tier and applies the tier to its users, and writes an rbac.role.update audit entry listing the modules whose level changed. Users holding the role get the new permissions within a few seconds. 400 for a built-in role, 404 outside the organization, 409 for a duplicate name.  
Access: signed-in user.  
Parameters: `rid` (path, integer); body: `name`: string; `description?`: string; `permissions?`: object; `copy_from?`: integer; `org_id?`: integer  

**`GET /api/v1/rbac/scope-options`** — Returns what a user's scope can name in an organization (the caller's; a super admin may pass org_id): its sites (id, name), agent groups (id, name, site id) and agents (id, name, hostname, OS, IP, group id, site id, status), all sorted by name — the searchable lists of the scope picker.  
Access: signed-in user.  
Parameters: `org_id` (query, integer)  

**`GET /api/v1/rbac/sites`** — Returns the sites of the caller's organization (all organizations for a super admin working across all), each with id, organization id, name, description, the ids of its agents and agent groups, and how many agents it covers (its own plus those of its groups).  
Access: signed-in user.  

**`POST /api/v1/rbac/sites`** — Creates a site (a location inside the organization: branch, data centre) in the caller's organization — a super admin may name org_id — writes an rbac.site.create audit entry and returns it. 409 when the organization already has a site with this name.  
Access: signed-in user.  
Parameters: body: `name`: string; `description?`: string; `org_id?`: integer  

**`DELETE /api/v1/rbac/sites/{sid}`** — Deletes a site: its agents and groups stay in the organization without a site, and users whose scope named only this site see no agents until their scope is changed (the response says how many such users there are). Writes an rbac.site.delete audit entry. 404 outside the caller's organization.  
Access: signed-in user.  
Parameters: `sid` (path, integer)  

**`PUT /api/v1/rbac/sites/{sid}`** — Renames a site or changes its description, writes an rbac.site.update audit entry and returns it. 404 for a site outside the caller's organization, 409 for a duplicate name.  
Access: signed-in user.  
Parameters: `sid` (path, integer); body: `name`: string; `description?`: string; `org_id?`: integer  

**`PUT /api/v1/rbac/sites/{sid}/members`** — Sets which agents and agent groups belong to a site (replacing the previous membership): agents and groups listed get the site, those previously in it and not listed lose it. Only agents and groups of the site's organization can be assigned (422 otherwise). Writes an rbac.site.members audit entry with what was added and removed.  
Access: signed-in user.  
Parameters: `sid` (path, integer); body: `agent_ids?`: integer[]; `group_ids?`: integer[]  

**`GET /api/v1/rbac/users`** — Returns the users of the caller's organization (every organization's for a super admin working across all): id, name, email, active and 2FA flags, organization, role (id, name, built-in key), scope (kind, ids and the names of the sites / groups / agents it names) and pre-9.3 role tier. Passwords and 2FA secrets are never returned.  
Access: signed-in user.  

**`POST /api/v1/rbac/users`** — Creates a user in the caller's organization (a super admin may name org_id) with a name, email, initial password (checked against the password policy), role and scope (kind all|sites|groups|agents with the ids of that kind, all of the same organization), and writes an rbac.user.create audit entry. The user signs in with that password and can enable 2FA. 409 when the email exists, 422 for a bad email, role, scope or weak password, 403 when a non-super admin assigns Super admin.  
Access: signed-in user.  
Parameters: body: `name?`: string; `email`: string; `password`: string; `role_id`: integer; `scope_kind?`: string; `scope_ids?`: integer[]; `org_id?`: integer  

**`DELETE /api/v1/rbac/users/{uid}`** — Deletes a user and their scope, writes an rbac.user.delete audit entry (the audit trail keeps their past actions). 400 for your own account, 403 for a super admin deleted by a non-super admin, 409 for the last active super admin, 404 outside your organization.  
Access: signed-in user.  
Parameters: `uid` (path, integer)  

**`PUT /api/v1/rbac/users/{uid}`** — Changes a user's name, role, scope, active flag and — super admins only — organization (moving a user to another organization resets their scope to all and requires a role valid there). Writes an rbac.user.update audit entry with the before/after values. The change applies to the user's requests within a few seconds; the pre-9.3 role claim in their token follows at their next token refresh. 400 when you demote, disable or re-scope yourself, 403 for super admins edited by a non-super admin, 409 when it would leave no active super admin, 404 outside your organization.  
Access: admin.  
Parameters: `uid` (path, integer); body: `name?`: string; `role_id?`: integer; `scope_kind?`: string; `scope_ids?`: integer[]; `is_active?`: boolean; `org_id?`: integer  

**`POST /api/v1/rbac/users/{uid}/password`** — Sets a new password for a user (checked against the password policy, 422 when weak) and writes an rbac.user.password audit entry (the password is never logged). Use Settings → change password for your own account. 403 for a super admin's password set by a non-super admin, 404 outside your organization.  
Access: signed-in user.  
Parameters: `uid` (path, integer); body: `password`: string  

**`POST /api/v1/rbac/users/{uid}/reset-2fa`** — Turns off two-factor authentication for a user who lost their authenticator (the secret is cleared; they sign in with the password and enrol again) and writes an rbac.user.reset_2fa audit entry. 409 when 2FA is not enabled, 403 for a super admin reset by a non-super admin, 404 outside your organization.  
Access: signed-in user.  
Parameters: `uid` (path, integer)  

### Events allowlist

**`GET /api/v1/events/allowlist`** — Lists the allowlist entries, newest first, with hits_total / hits_24h / hits_7d / last_hit_at, a 24-value hourly sparkline (oldest first), the entry as an import line, and the runtime state (events and detections dropped / muted since the API started, last reload / flush). `counts` are over all entries (active / disabled / expired).  
Access: signed-in user.  
Parameters: `q` (query, string) — text in the name, reason, owner or matchers; `action` (query, string) — drop | mute; `state` (query, string) — active | disabled | expired; `kind` (query, string) — allowlist | rule_disable; `agent` (query, string) — only entries whose scope covers this agent  

**`POST /api/v1/events/allowlist`** — Creates an entry (admin / analyst). The body is validated (name, reason, action drop|mute, scope and its targets, at least one matcher; rule_disable entries match only the rule; expiry in the future); 400 lists every problem, 409 when the name is taken. The ingest matcher is rebuilt at once. Audited as events.allowlist.create.  
Access: admin or analyst.  
Parameters: body: `name?`: string; `reason?`: string; `owner?`: string; `kind?`: string; `action?`: string; `enabled?`: boolean; `expires_at?`: string; `scope?`: string; `scope_groups?`: string[]; `scope_sites?`: string[]; `scope_agents?`: string[]; `matchers?`: object  

**`GET /api/v1/events/allowlist/draft`** — A pre-filled entry for "Allowlist…" on an Events row: the detection's rule, the source event's image path + SHA-256 (or the process name when the agent sent no path), scoped to this agent; plus the alert, the rule (Sigma title / description / false positives, or the engine rule), the source event found in the event tables (null when it aged out) and further matchers it could add (user, parent, command line, addresses). 404 when the alert does not exist.  
Access: signed-in user.  
Parameters: `alert_id` (query, integer, required) — security_alerts id of the Events row  

**`GET /api/v1/events/allowlist/export`** — Every entry as one text line each (the import format: `key=value; …`), oldest first, preceded by a comment header. Returns {text, count}.  
Access: signed-in user.  

**`POST /api/v1/events/allowlist/import`** — Reads text lines (the export format). Entries are matched by name (case-insensitive): new names are created, existing ones replaced (counters kept); mode `sync` also deletes entries whose name is not in the text. With dry_run (default) nothing changes and the plan is returned: {create, update, unchanged, delete, errors: [{line, text, error}]}. Applying is all-or-nothing: any invalid line → 400 with the errors and nothing written. Admin / analyst; audited as events.allowlist.import.  
Access: admin or analyst.  
Parameters: body: `text?`: string; `mode?`: string — merge: create new names, update existing ones; sync: also delete entries not in the text; `dry_run?`: boolean  

**`GET /api/v1/events/allowlist/options`** — What the editor offers: agents (name, group, site, online), agent groups, sites (Compliance asset locations of agents), the matcher catalogue, raw-field ops, actions, scopes and categories.  
Access: admin.  

**`POST /api/v1/events/allowlist/preview`** — Counts, without saving, the stored events of the last 24 h and 7 days this entry would have matched (for an entry with a rule: the events whose detection by that rule it would have suppressed) and, with a rule, that rule's detections in scope. At most 200,000 newest events are read per table; `capped` says when that limit was hit (the 7-day figure is then a lower bound). 400 lists invalid matchers.  
Access: signed-in user.  
Parameters: body: `name?`: string; `reason?`: string; `owner?`: string; `kind?`: string; `action?`: string; `enabled?`: boolean; `expires_at?`: string; `scope?`: string; `scope_groups?`: string[]; `scope_sites?`: string[]; `scope_agents?`: string[]; `matchers?`: object  

**`DELETE /api/v1/events/allowlist/{entry_id}`** — Deletes an entry and its hourly hit buckets (admin / analyst). Detections it muted stay muted (they keep allowlist_id for the record). Audited as events.allowlist.delete with the entry's content.  
Access: admin or analyst.  
Parameters: `entry_id` (path, integer)  

**`GET /api/v1/events/allowlist/{entry_id}`** — One entry with its counters, sparkline and 7-day hits. 404 when it does not exist.  
Access: signed-in user.  
Parameters: `entry_id` (path, integer)  

**`PATCH /api/v1/events/allowlist/{entry_id}`** — Enables or disables an entry (admin / analyst). The matcher is rebuilt at once. Audited as events.allowlist.enable / events.allowlist.disable.  
Access: admin or analyst.  
Parameters: `entry_id` (path, integer); body: `enabled`: boolean  

**`PUT /api/v1/events/allowlist/{entry_id}`** — Replaces an entry (admin / analyst); counters are kept. Same validation as create (an expiry already in the past is accepted only when it is unchanged). 404 / 400 / 409 as for create. Audited as events.allowlist.update with the changed fields.  
Access: admin or analyst.  
Parameters: `entry_id` (path, integer); body: `name?`: string; `reason?`: string; `owner?`: string; `kind?`: string; `action?`: string; `enabled?`: boolean; `expires_at?`: string; `scope?`: string; `scope_groups?`: string[]; `scope_sites?`: string[]; `scope_agents?`: string[]; `matchers?`: object  

### Vulnerabilities

**`GET /api/v1/vuln/cves`** — Returns the CVEs found in the scope, one row each: severity, highest CVSS, EPSS and percentile, KEV and its due date, affected hosts, products, fixed versions / KBs, sources, best confidence, first seen, NVD summary. Sorted by `sort` (risk = KEV first, then severity, CVSS, hosts), paged with limit / offset; `q` searches CVE id and product.  
Access: signed-in user.  
Parameters: `limit` (query, integer, default 100); `offset` (query, integer, default 0); `sort` (query, string, default risk); `site` (query, string); `group` (query, string); `os` (query, string); `severity` (query, string); `kev` (query, boolean, default False); `product` (query, string); `state` (query, string, default open); `q` (query, string)  

**`GET /api/v1/vuln/cves/{cve_id}`** — Returns one CVE: summary, published, CVSS (score, vector, version, source), CWE, references, EPSS, KEV (added, due, ransomware use) and every finding of it in the scope (host, site, group, product, installed / fixed version, source, confidence, state, acceptance). 404 when nothing is known about it.  
Access: signed-in user.  
Parameters: `cve_id` (path, string); `site` (query, string); `group` (query, string); `os` (query, string); `severity` (query, string); `kev` (query, boolean, default False); `product` (query, string); `state` (query, string, default open); `q` (query, string)  

**`GET /api/v1/vuln/export.csv`** — Downloads hosts, CVEs, findings or missing patches of the scope as CSV (text/csv attachment guardlynx-vulnerabilities-<kind>-<date>.csv).  
Access: signed-in user.  
Parameters: `kind` (query, string, required); `site` (query, string); `group` (query, string); `os` (query, string); `severity` (query, string); `kev` (query, boolean, default False); `product` (query, string); `state` (query, string, default open); `q` (query, string)  

**`GET /api/v1/vuln/findings`** — Returns the individual findings (host × CVE × product) in the scope, riskiest first, up to `limit`.  
Access: signed-in user.  
Parameters: `limit` (query, integer, default 1000); `site` (query, string); `group` (query, string); `os` (query, string); `severity` (query, string); `kev` (query, boolean, default False); `product` (query, string); `state` (query, string, default open); `q` (query, string)  

**`POST /api/v1/vuln/findings/accept`** — Accepts the risk of the given open findings until `until` (at most 365 days ahead) with a written `reason`: they leave the open counts, keep being matched, and return to open by themselves when the date passes or when reopened. Fixed findings are skipped. Analyst, admin or super_admin; audited as vuln.accept with every CVE / host. 422 for a date in the past or too far ahead.  
Access: admin.  
Parameters: body: `ids`: integer[]; `reason`: string; `until`: string  

**`POST /api/v1/vuln/findings/reopen`** — Withdraws the acceptance of the given findings (they count as open again; the last acceptance stays on the row for the record). Analyst, admin or super_admin; audited as vuln.reopen.  
Access: admin.  
Parameters: body: `ids`: integer[]; `reason?`: string  

**`GET /api/v1/vuln/hosts`** — Returns one row per enrolled agent in the scope: open findings per severity, KEV findings, accepted risks, a risk score (critical×10 + high×5 + medium×2 + low + KEV×20), site, group, OS, software count, when the last inventory arrived and was matched, and why there is no inventory when there is none. With severity / kev / product filters only hosts that have such findings are listed.  
Access: signed-in user.  
Parameters: `site` (query, string); `group` (query, string); `os` (query, string); `severity` (query, string); `kev` (query, boolean, default False); `product` (query, string); `state` (query, string, default open); `q` (query, string)  

**`GET /api/v1/vuln/hosts/{agent_name}`** — Returns one host: identity (site, group, OS), the inventory facts (OS build, package format, item count, vendor advisories, collector errors, last match summary per source) and its findings — open, accepted and fixed unless `state` narrows it — with installed / fixed version, source, confidence, how it was matched. `software=1` adds the installed software (Windows programs with their CPE mapping, or none), `sq` filters it. 404 if the agent is unknown or removed.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `software` (query, boolean, default False); `sq` (query, string); `site` (query, string); `group` (query, string); `os` (query, string); `severity` (query, string); `kev` (query, boolean, default False); `product` (query, string); `state` (query, string, default open); `q` (query, string)  

**`POST /api/v1/vuln/hosts/{agent_name}/scan`** — Asks the agent to collect and send its software inventory now (MQTT command `vuln_scan`, up to 10 min) and returns its answer (item count, vendor advisories, collector errors). The inventory is matched within a minute of arriving. Analyst, admin or super_admin; audited. 504 if the agent does not answer, 409 when the agent version has no inventory collector (older than 9.3).  
Access: admin.  
Parameters: `agent_name` (path, string)  

**`PUT /api/v1/vuln/hosts/{agent_name}/site`** — Sets (or clears with an empty value) the host's site. When a site of that name exists in the agent's organization (Users -> Sites) the agent is put in it (agents.site_id, the same site RBAC scopes use); the Location of its asset in the compliance asset register is set too (created when the evidence engine has not yet), and is what is used for agents outside any organization site. Admin only; audited as vuln.site.set. 404 if the agent is unknown.  
Access: admin or analyst.  
Parameters: `agent_name` (path, string); body: `site?`: string  

**`GET /api/v1/vuln/options`** — Returns the filter values that exist: sites (asset register locations of enrolled agents), agent groups (id + name), OS families and distribution ids seen in the inventories, the severities, and the agent count.  
Access: signed-in user.  

**`GET /api/v1/vuln/overview`** — Returns the overview for the scope: open findings by severity (accepted risks counted apart), distinct open CVEs and those in the CISA KEV catalog, hosts in scope / with an inventory / affected / without an inventory (with the reason), the daily open-findings trend over `days`, counts by site and by group, the 10 most vulnerable hosts, the 10 riskiest CVEs and the status of every source (unreachable since …).  
Access: signed-in user.  
Parameters: `days` (query, integer, default 30); `site` (query, string); `group` (query, string); `os` (query, string); `severity` (query, string); `kev` (query, boolean, default False); `product` (query, string); `state` (query, string, default open); `q` (query, string)  

**`GET /api/v1/vuln/patches`** — Returns the missing patches of the scope from the patch inventory (Compliance → Patches): Windows KBs pending on the hosts with the CVEs each KB fixes (MSRC security updates) and their MSRC severity, Linux packages with a pending security update with the advisory, severity and CVEs (the hosts' vendor advisories); hosts per patch, KEV CVEs, oldest pending date. Severity / kev / product filters apply to the patch.  
Access: signed-in user.  
Parameters: `site` (query, string); `group` (query, string); `os` (query, string); `severity` (query, string); `kev` (query, boolean, default False); `product` (query, string); `state` (query, string, default open); `q` (query, string)  

**`GET /api/v1/vuln/report`** — Returns the vulnerability report of the scope as JSON (overview, hosts, top 50 CVEs, missing patches).  
Access: signed-in user.  
Parameters: `site` (query, string); `group` (query, string); `os` (query, string); `severity` (query, string); `kev` (query, boolean, default False); `product` (query, string); `state` (query, string, default open); `q` (query, string)  

**`GET /api/v1/vuln/report.pdf`** — The fleet / site / group report as a PDF (application/pdf attachment). Schedule it from the page (Schedule…) or under Administration → Policies → Scheduled reports with report type `vulnerabilities` and filters {site, group}.  
Access: signed-in user.  
Parameters: `site` (query, string); `group` (query, string); `os` (query, string); `severity` (query, string); `kev` (query, boolean, default False); `product` (query, string); `state` (query, string, default open); `q` (query, string)  

**`GET /api/v1/vuln/rules`** — Returns the vulnerability detection rules (VULN-KEV-PRESENT, VULN-CRITICAL-NEW) with enabled, severity and description as stored (edit them under Policies → Detection rules).  
Access: signed-in user.  

**`GET /api/v1/vuln/settings`** — Returns the vulnerability settings: whether an NVD API key is stored (its last 4 characters only — the key is never returned), MSRC months, re-match interval, enabled sources, admin CPE mappings, who changed them last.  
Access: signed-in user.  

**`PUT /api/v1/vuln/settings`** — Saves the settings. `nvd_api_key`: a new key (stored Fernet-encrypted with CRED_ENC_KEY, never returned or logged; raises the NVD limit from 5 to 50 requests per 30 s), "" to remove it, omitted to keep it. `sources`: {osv, nvd, msrc, kev, epss: true|false}. `custom_mappings`: Windows program name regex (+ optional publisher regex) → CPE vendor / product, checked before the built-in rules. Changing sources or mappings triggers a re-match. Admin only; audited as vuln.settings (the key itself never appears in the audit). 422 on an invalid regex.  
Access: admin or analyst.  
Parameters: body: `nvd_api_key?`: string; `msrc_months?`: integer; `rematch_hours?`: integer; `sources?`: object; `custom_mappings?`: MappingIn[]  

**`GET /api/v1/vuln/sources`** — Returns every source (OSV.dev, NVD, MSRC, CISA KEV, FIRST EPSS): enabled, last successful answer, last error, unreachable since (the server could not connect), rate-limit backoff, calls in the last pass; the cache sizes per kind and the matching service state.  
Access: signed-in user.  

**`POST /api/v1/vuln/sources/sync`** — Re-matches every host now and refreshes the KEV catalog (the next pass starts at once; it runs in the background and uses the caches). Analyst, admin or super_admin; audited as vuln.sync.  
Access: admin.  

### Backups

**`GET /api/v1/backups/agents`** — Enrolled agents for the policy form: name, OS (and windows / linux), online, agent version, and whether the version has the v9.3 backup commands (unknown when the agent never reported a version).  
Access: admin or analyst.  

**`GET /api/v1/backups/catalog`** — What the Backups forms offer: providers (label, storage classes, server-side encryption options, part / object limits), database engines with their backup methods, application-server presets per OS (paths, excludes; IIS is Windows only), schedule modes, the RADIS self-backup items and the alert rules. v9.6.0: per engine / method what it can do (incremental, pitr = restore to any second, restore = automatic restore) with a note, and the defaults of the chain options (full_every_days, log_every_minutes, ransomware_threshold). Admin only.  
Access: admin or analyst.  

**`GET /api/v1/backups/destinations`** — Destinations (bucket / container per provider) without credentials: a hint of the key, last test result with every step, how many policies use it and the least-privilege policy text to grant. Admin only.  
Access: admin or analyst.  

**`POST /api/v1/backups/destinations`** — Adds a destination: OCI Object Storage (a Cloud & SSH keys account's API key or its own), AWS S3, Azure Blob, Google Cloud Storage or S3-compatible (endpoint + region + path-style). Validates the fields per provider and the key material (OCI key vs fingerprint, GCS JSON, Azure base64); credentials are Fernet-encrypted and never returned. Run Test afterwards. Admin, audited.  
Access: admin or analyst.  
Parameters: body: `name`: string; `provider`: string; `bucket`: string; `prefix?`: string; `region?`: string; `endpoint?`: string; `path_style?`: boolean; `storage_class?`: string; `sse?`: string; `kms_key_id?`: string; `oci_namespace?`: string; `oci_account_id?`: integer; `account_name?`: string; `enabled?`: boolean; `access_key_id?`: string; `secret_access_key?`: string; `account_key?`: string; `service_account_json?`: string; `tenancy_ocid?`: string; `user_ocid?`: string; `fingerprint?`: string; `private_key?`: string; `passphrase?`: string  

**`DELETE /api/v1/backups/destinations/{dest_id}`** — Deletes a destination and its stored credentials (nothing in the bucket is touched). Refused while a policy uses it. Admin, audited.  
Access: admin or analyst.  
Parameters: `dest_id` (path, integer)  

**`PATCH /api/v1/backups/destinations/{dest_id}`** — Edits a destination. Omitted fields are unchanged; blank secrets keep the stored credentials; changing the provider needs new credentials. The last test result is cleared when anything that affects access changed. Admin, audited.  
Access: admin or analyst.  
Parameters: `dest_id` (path, integer); body: `name?`: string; `provider?`: string; `bucket?`: string; `prefix?`: string; `region?`: string; `endpoint?`: string; `path_style?`: boolean; `storage_class?`: string; `sse?`: string; `kms_key_id?`: string; `oci_namespace?`: string; `oci_account_id?`: integer; `account_name?`: string; `enabled?`: boolean; `access_key_id?`: string; `secret_access_key?`: string; `account_key?`: string; `service_account_json?`: string; `tenancy_ocid?`: string; `user_ocid?`: string; `fingerprint?`: string; `private_key?`: string; `passphrase?`: string  

**`POST /api/v1/backups/destinations/{dest_id}/test`** — Writes, reads back and deletes a small object under <prefix>/.guardlynx-test/ with the stored credentials and reports every step with the provider's exact error and the permission it needs (e.g. 'the credential needs s3:DeleteObject on bucket ...'). The result is stored on the destination. Admin, audited.  
Access: admin or analyst.  
Parameters: `dest_id` (path, integer)  

**`GET /api/v1/backups/overview`** — Header numbers of the Backups page: destinations / policies count, runs of the last 24 h by state, active runs, the next scheduled runs, the newest successful backup per policy, the loop state (ticks, last error, max concurrent runs) and whether the self-backup can run here (pg_dump found, where the host configuration is read). Only stored facts - nothing invented.  
Access: admin or analyst.  

**`GET /api/v1/backups/policies`** — Backup policies with their destination, schedule text, next / last run and last success. v9.6.0: capabilities (what the method can do), protect (retention frozen after a ransomware suspicion), verify (last integrity check) and agent_too_old (the policy asks for incremental or log backups but its agent is older than 9.6.0). Admin only.  
Access: admin or analyst.  

**`POST /api/v1/backups/policies`** — Adds a backup policy: what (database service on an agent with its method, application-server paths with excludes and quiesce commands, or RADIS itself), where (destination), when (schedule + timezone or cron, run window), keep (last N and/or N days) and options (compression, client-side AES-256-GCM encryption, manifest, part size, upload threads, signed URL lifetime). Validated against the agent's OS and configured services. With encryption on, the answer carries the new key ONCE (data.encryption_key) - it is never returned again. Admin, audited.  
Access: admin or analyst.  
Parameters: body: `name`: string; `kind`: string; `agent_name?`: string; `destination_id`: integer; `enabled?`: boolean; `source?`: object; `schedule?`: object; `run_window?`: object; `keep_last?`: integer; `keep_days?`: integer; `options?`: object; `backup_user?`: string; `backup_password?`: string; `clear_backup_credential?`: boolean  

**`DELETE /api/v1/backups/policies/{policy_id}`** — Deletes a policy (its schedule stops; run history and the objects in the bucket are kept). Refused while a run is active. Encryption keys are deleted with it - download them first if old encrypted backups must stay readable. Admin, audited.  
Access: admin or analyst.  
Parameters: `policy_id` (path, integer)  

**`GET /api/v1/backups/policies/{policy_id}`** — One policy (no secrets: the backup user only as a hint, the encryption key only as its id). Admin only.  
Access: admin or analyst.  
Parameters: `policy_id` (path, integer)  

**`PATCH /api/v1/backups/policies/{policy_id}`** — Edits a policy; omitted fields stay. Turning encryption on creates a key returned ONCE (data.encryption_key); turning it off keeps the old keys for old backups. The next scheduled run is recomputed. Admin, audited.  
Access: admin or analyst.  
Parameters: `policy_id` (path, integer); body: `name?`: string; `kind?`: string; `agent_name?`: string; `destination_id?`: integer; `enabled?`: boolean; `source?`: object; `schedule?`: object; `run_window?`: object; `keep_last?`: integer; `keep_days?`: integer; `options?`: object; `backup_user?`: string; `backup_password?`: string; `clear_backup_credential?`: boolean  

**`POST /api/v1/backups/policies/{policy_id}/release-freeze`** — Releases the retention freeze set when ransomware was suspected on the source (BACKUP-RANSOMWARE). Until then no older backup of the policy is deleted. Do it after the machine was checked (and, if it was hit, restored from a backup taken before the flagged one). The next backup applies retention again. Admin, audited.  
Access: admin or analyst.  
Parameters: `policy_id` (path, integer)  

**`POST /api/v1/backups/policies/{policy_id}/restore`** — Starts a restore to target_time (v9.6.0). The agent builds a copy in `dir` - a new or empty folder, never the original or a folder inside it - and for databases starts it on `port` (not the original's) recovered to that second; start=false only prepares it. The original is never touched. Every object is checked against the size and SHA-256 recorded at backup time before it is used. PostgreSQL (pg_basebackup), MariaDB / MySQL (mariabackup / xtrabackup) and file backups; other methods: use a run's restore steps. One restore per agent at a time. Admin, audited (no secrets, no links).  
Access: admin or analyst.  
Parameters: `policy_id` (path, integer); body: `target_time`: string; `dir`: string — new or empty folder on the agent; `port?`: integer — databases: port of the restored copy; `start?`: boolean; `agent_name?`: string — default: the policy's agent; `os_user?`: string  

**`POST /api/v1/backups/policies/{policy_id}/restore-plan`** — The backups a restore to target_time needs, in the order they are applied (full, incrementals, log backups), the moment the copy will really contain (restored_to; exact=false when there are no log backups for that time and the newest backup before it is used), the download size and notes (for example backups taken while ransomware was suspected). Nothing is started. 409 with the restorable range when the moment is not covered. Admin only.  
Access: admin or analyst.  
Parameters: `policy_id` (path, integer); body: `target_time`: string — ISO 8601 with a time zone  

**`GET /api/v1/backups/policies/{policy_id}/restore-points`** — What can be restored for a policy (v9.6.0). Per chain (a full backup with its incremental and log backups): from / to, any_second (true when log backups cover the range without a hole: every second between from and to can be restored; otherwise only the moments in points), the number of backups and log backups and the size in the bucket. Also the policy's capabilities, whether its retention is frozen (ransomware suspected) and the result of the last integrity check. Admin only.  
Access: admin or analyst.  
Parameters: `policy_id` (path, integer)  

**`POST /api/v1/backups/policies/{policy_id}/rotate-key`** — New AES-256 key for the policy's future runs, returned ONCE (data.encryption_key). Earlier keys stay stored (encrypted) so old backups keep their key id. Only for policies with encryption on. Admin, audited.  
Access: admin or analyst.  
Parameters: `policy_id` (path, integer)  

**`POST /api/v1/backups/policies/{policy_id}/run`** — "Backup now": queues a run of the policy (also when the policy is disabled). 409 when a run of it is still active. The loop starts it within seconds (respecting one run per agent and BACKUP_MAX_CONCURRENT). v9.6.0: backup_type full | incremental | log forces the type (full starts a new chain); without it the policy's mode decides. Admin, audited.  
Access: admin or analyst.  
Parameters: `policy_id` (path, integer); body: RunIn  

**`POST /api/v1/backups/policies/{policy_id}/verify`** — Integrity check now: every object of every kept backup of the policy must be in the bucket with the size RADIS recorded (the loop does this once a day). Returns checked, missing, changed, error; raises BACKUP-TAMPERED when something is missing or changed. Admin, audited.  
Access: admin or analyst.  
Parameters: `policy_id` (path, integer)  

**`GET /api/v1/backups/restores`** — Restores, newest first: policy, agent, the moment asked for and the one restored, target folder / port, state, progress, the last step and the result (where the copy is, how to connect, what to do next). Admin only.  
Access: admin or analyst.  
Parameters: `policy_id` (query, integer); `limit` (query, integer, default 50)  

**`GET /api/v1/backups/restores/{restore_id}`** — One restore with its plan and the full step log (server and agent steps). Admin only.  
Access: admin or analyst.  
Parameters: `restore_id` (path, integer)  

**`POST /api/v1/backups/restores/{restore_id}/cancel`** — Cancels a queued or running restore. The agent stops; the restore folder is left as it is for inspection and is deleted by hand. Admin, audited.  
Access: admin or analyst.  
Parameters: `restore_id` (path, integer)  

**`GET /api/v1/backups/runs`** — Run history, newest first: state (or 'active' for every running state), size, duration, object keys, checksum, progress and the last step. Filters policy_id, state, agent_name; paging limit / offset (total in the answer). v9.6.0: every run has backup_type (full | incremental | log), chain_id, covers_to, source_bytes and saved_pct (compression); successful log backups are left out unless logs=true (a policy with continuous log backup writes one every few minutes; failed ones always show); backup_type and chain_id filter. Admin only.  
Access: admin or analyst.  
Parameters: `policy_id` (query, integer); `state` (query, string); `agent_name` (query, string); `limit` (query, integer, default 50); `offset` (query, integer, default 0); `logs` (query, boolean, default False); `backup_type` (query, string); `chain_id` (query, integer)  

**`GET /api/v1/backups/runs/{run_id}`** — One run with its full step log (server and agent steps, timestamps), the artifact the agent produced (name, size, sha256, format, tool version) and the upload plan (single / multipart, part size, parts done). Admin only.  
Access: admin or analyst.  
Parameters: `run_id` (path, integer)  

**`POST /api/v1/backups/runs/{run_id}/cancel`** — Cancels an active run: a queued run stops at once; a running one is marked 'cancelling' and its driver stops the agent's dump or upload, aborts the multipart upload and has the agent delete its staging folder. Admin, audited.  
Access: admin or analyst.  
Parameters: `run_id` (path, integer)  

**`POST /api/v1/backups/runs/{run_id}/download-link`** — Short-lived signed GET URL(s) of a finished run's backup object and manifest (S3 / GCS presigned GET, Azure read SAS, OCI ObjectRead PAR), valid ttl_minutes (default 15, at most 720), for a manual restore. Admin, audited (the URL itself is not stored in the audit log).  
Access: admin or analyst.  
Parameters: `run_id` (path, integer); body: `ttl_minutes?`: integer  

**`GET /api/v1/backups/runs/{run_id}/log`** — The run's full step log as plain text (Content-Disposition attachment backup-run-<id>.log) for copy / download. Admin only.  
Access: admin or analyst.  
Parameters: `run_id` (path, integer)  

**`GET /api/v1/backups/runs/{run_id}/restore`** — Written restore steps for a finished run, per type and the agent's OS (download with a link, check the sha256, decrypt with tools/backup-decrypt.py when encrypted, then pg_restore / mysql / mongorestore / RMAN / impdp / unpack / TimescaleDB restore), each with the shell it runs in. Restore is manual by design - RADIS never overwrites a database or server. Admin only.  
Access: admin or analyst.  
Parameters: `run_id` (path, integer)  

**`POST /api/v1/backups/runs/{run_id}/retry`** — Queues the policy of a failed or cancelled run again (a new run with retry_of). 409 while a run of the policy is active. Admin, audited.  
Access: admin or analyst.  
Parameters: `run_id` (path, integer)  

**`POST /api/v1/backups/schedule/preview`** — Validates a schedule ({mode: manual|hourly|daily|weekly|monthly|cron, time, weekdays, day, minute, every, cron, timezone}) and returns its description and the next runs (UTC and local), so the form can show exactly when backups happen (DST handled by the timezone). 400 with the reason when invalid.  
Access: admin or analyst.  
Parameters: body: `schedule`: object; `run_window?`: object; `count?`: integer  

**`GET /api/v1/backups/sources`** — The database services configured on an agent (from Agents -> credentials: engine, service, host, port, database, user, has_password - never the password) with the backup methods of each engine, plus the agent's OS. A database backup uses the credential the agent's DB inspector holds for the service (or a dedicated backup user entered on the policy).  
Access: admin or analyst.  
Parameters: `agent_name` (query, string, required)  

### Database

**`GET /api/v1/admin/database`** — Returns the state of the application's database: every index RADIS declares (performance indexes first, each with the query it serves) and whether it is ready, building (with phase and percent from pg_stat_progress_create_index), covered by an equivalent index, missing or failed (last error from db_index_builds); the builder's state; the 20 largest tables with rows, size, sequential / index scans and last vacuum / analyze; the 15 slowest statements by mean time when pg_stat_statements is installed (constants are already replaced by $n); PostgreSQL version, TimescaleDB, database size. Read only.  
Access: signed-in user.  

**`POST /api/v1/admin/database/indexes/build`** — Starts building the missing (or failed / invalid) indexes now, in the background of this API process: CREATE INDEX CONCURRENTLY one at a time (per chunk on TimescaleDB hypertables), so reads and writes continue; ANALYZE after each. One builder per database (advisory lock). Returns started=false when a build is already running here. Audited.  
Access: signed-in user.  
Parameters: body: `names?`: string[] — only these indexes (default: every missing one)  

### Patch jobs

**`GET /api/v1/patching/agents/{name}/jobs`** — One agent's patch jobs (install, rollback, OS pre-check, OS upgrade), newest first, with steps and results.  
Access: signed-in user.  
Parameters: `name` (path, string); `limit` (query, integer, default 30)  

**`GET /api/v1/patching/agents/{name}/rollback-options`** — What can be rolled back on this agent. Windows: the installed KBs from the latest inventory, each with a `removable` hint (servicing stack updates never; cumulative updates often only with DISM). Linux: asks the agent (`patch_history`): dnf / yum transactions (or, with `transaction_id`, that transaction's packages), or for an apt `package` the previous version from dpkg.log and whether it is still in the repository or the apt cache.  
Access: signed-in user.  
Parameters: `name` (path, string); `transaction_id` (query, integer); `package` (query, string)  

**`GET /api/v1/patching/batches`** — Patch job batches, newest first (optionally one `kind`): id, name, kind, scope, params, concurrency, stop_after_failures, start_at, window_end, schedule_id, state (queued | running | paused | done | cancelled | stopped), counts {total, queued, active, rebooting, done, partial, failed, offline, skipped, cancelled}, error, created_by / at, started / finished.  
Access: signed-in user.  
Parameters: `kind` (query, string); `limit` (query, integer, default 50)  

**`POST /api/v1/patching/batches`** — Starts installing updates (analyst, admin; audited). Target: `agents` (names, e.g. the rows selected on the Patches tab) | `group_ids` | `all`, optionally one `os`. `params`: scope security | critical_important | all | items (+ `items`: KBs / package names), reboot {policy never | if_required | always, delay_minutes, message shown to signed-in Windows users}. `concurrency` agents at a time, `stop_after_failures` (0 = never), `start_at` (run at a time; default now) and `window_minutes` (agents not started before start_at + window are skipped). The loop sends `patch_install` to online agents; offline ones wait (24 h, or until the window ends). Returns the batch with one job per agent (skipped ones say why). v9.16: the patch policy applies - an excepted machine is skipped, deferred and excepted updates are held back (not when you picked updates by name), machines of one HA set go one at a time (`ha_order`), `ring` limits the batch to one ring, and on a blackout day the call answers 409 unless `blackout_acknowledged`.  
Access: signed-in user.  
Parameters: body: `agents?`: string[]; `group_ids?`: integer[]; `all?`: boolean; `os?`: string; `name?`: string; `params?`: object; `concurrency?`: integer; `stop_after_failures?`: integer; `start_at?`: string; `window_minutes?`: integer; `ring?`: string — v9.16: only the machines of this ring; `ha_order?`: boolean; `blackout_acknowledged?`: boolean — v9.16: start although today is a blackout day  

**`GET /api/v1/patching/batches/{bid}`** — One batch with its jobs: per agent the state, the agent's last phase and progress (n / m and the update being installed), every server and agent step, the result (installed / failed updates, verification after the reboot, leapp inhibitors), the reboot record and elapsed seconds. Poll it (5 s) for live progress.  
Access: signed-in user.  
Parameters: `bid` (path, integer)  

**`POST /api/v1/patching/batches/{bid}/{action}`** — `pause` (stop sending; running agents finish), `resume`, `cancel` (queued agents are cancelled; agents already installing finish and are verified). Install batches: analyst or admin; rollback and OS upgrade batches: admin. 409 when the batch state does not allow it. Audited.  
Access: signed-in user.  
Parameters: `bid` (path, integer); `action` (path, string)  

**`GET /api/v1/patching/jobs/{job_id}`** — One patch job with steps, progress, result, reboot record and OS before / after.  
Access: signed-in user.  
Parameters: `job_id` (path, integer)  

**`POST /api/v1/patching/jobs/{job_id}/fetch`** — Asks the agent for this job now (`patch_job_status`, 30 s) and stores its text log, result and reboot record on the job (analyst, admin; audited). 409 when the agent does not answer or does not know the job.  
Access: signed-in user.  
Parameters: `job_id` (path, integer)  

**`GET /api/v1/patching/jobs/{job_id}/log`** — The complete log of one patch job as plain text: header, parameters, every server and agent step in order (sent, accepted, searching, downloading n/m, installing n/m with names, reboot scheduled / started, back online, post-scan, verified), the result as JSON and the agent's own text log (package manager / Windows Update output). `Content-Disposition` names the file for a download.  
Access: signed-in user.  
Parameters: `job_id` (path, integer)  

**`POST /api/v1/patching/jobs/{job_id}/retry`** — Queues the same work for the same agent again: in its batch when that is still open, else as a new one-agent batch (install: analyst or admin; rollback / pre-check: admin; an OS upgrade is never retried - run the pre-check and confirm again). 409 while a job is open on that agent. Audited.  
Access: signed-in user.  
Parameters: `job_id` (path, integer)  

**`GET /api/v1/patching/os-upgrade`** — Per enrolled agent: OS (inventory name / version), online, the latest OS upgrade pre-check (state, passed, finished, valid until = finished + 24 h, target, blockers, leapp inhibitors with remediation hints and commands) and the latest upgrade job (state, phase, OS before / after). `can_upgrade` + `why` say whether step 2 is allowed now.  
Access: signed-in user.  

**`POST /api/v1/patching/os-upgrade/check`** — Step 1 of an OS version upgrade (admin; audited): the pre-check job. Oracle Linux / RHEL / Alma / Rocky 7->8, 8->9: installs `leapp-upgrade` from the vendor repository when missing, runs `leapp preupgrade` and returns the inhibitors from /var/log/leapp/leapp-report.json. Ubuntu: `do-release-upgrade -c` (+ pending reboot / pending updates). Windows: `method` auto = the feature update Windows Update offers (Upgrades category), iso = `setup.exe /auto upgrade /quiet /noreboot /compat scanonly` from `iso_path` (a folder, setup.exe or an .iso that is mounted). Changes nothing on the machine except installing leapp. `target` (e.g. 9.4) is passed to leapp.  
Access: signed-in user.  
Parameters: body: `agents`: string[]; `method?`: string; `iso_path?`: string; `target?`: string  

**`POST /api/v1/patching/os-upgrade/upgrade`** — Step 2 of an OS version upgrade (admin; audited). Allowed only when the agent's latest pre-check passed within 24 h, no upgrade is open on it, `confirm_hostname` equals the machine's host name (or the agent name when no host name is known; case-insensitive) and `acknowledge_backup` is true (a VM snapshot / backup was taken). Uses the method / ISO path / target of that pre-check. The machine restarts per `reboot` (leapp and feature updates finish during the restart; it is offline for 30-90 min) and the job verifies the new OS version when the agent is back. 409 with the reason otherwise.  
Access: signed-in user.  
Parameters: body: `agent_name`: string; `confirm_hostname`: string; `reboot?`: Reboot; `acknowledge_backup?`: boolean  

**`POST /api/v1/patching/plan`** — Plans a patch job without starting it (analyst, admin). Per agent: OS, online, group, agent version, inventory counts, how many pending updates match the install scope (from the latest inventory), a skip reason (macOS / unknown OS / a job already open on that agent) and - with `prechecks` (default) - the agent's own pre-checks over MQTT (`patch_precheck`, 45 s, online agents in parallel): privileges (SYSTEM / root), free disk, pending reboot, battery / AC, package manager present and not locked (Windows: installer busy), each ok | warn | fail. Also returns `pending_items`: the union of pending KBs / packages of these agents for the 'specific updates' picker.  
Access: signed-in user.  
Parameters: body: `agents?`: string[]; `group_ids?`: integer[]; `all?`: boolean; `os?`: string; `kind?`: string; `params?`: object; `prechecks?`: boolean  

**`POST /api/v1/patching/rollback`** — Rolls back one update on one agent (admin only; audited; the console confirms in the page first). Windows: `kb` -> `wusa /uninstall /kb:<n> /quiet /norestart` (servicing stack updates are refused, combined cumulative updates that wusa cannot remove are reported with the DISM alternative). dnf / yum: `transaction_id` -> `dnf history undo <id>`. Debian / Ubuntu: `package` -> `apt-get install pkg=<previous version>` when that version is still in the repository or the apt cache. `reboot` policy as for installs. The job is verified with a fresh inventory (after the reboot when one happens).  
Access: signed-in user.  
Parameters: body: `agent_name`: string; `kb?`: string; `transaction_id?`: integer; `package?`: string; `title?`: string; `reboot?`: Reboot  

**`GET /api/v1/patching/schedules`** — Patch schedules: name, enabled, target, install params (scope, items, reboot), frequency, weekdays, window start (local), length, time zone, concurrency, stop after failures, next run (UTC), the next three windows, last run / batch / result.  
Access: signed-in user.  

**`POST /api/v1/patching/schedules`** — Creates a recurring patch schedule (admin; audited): target (agents / groups / all, OS), install params, daily or weekly (weekdays 0 = Monday) with a window start HH:MM in an IANA time zone and its length; each window creates one install batch limited to the window (agents not started inside it are skipped; a window missed while the server was down is skipped).  
Access: signed-in user.  
Parameters: body: `agents?`: string[]; `group_ids?`: integer[]; `all?`: boolean; `os?`: string; `name`: string; `enabled?`: boolean; `params?`: object; `frequency?`: string; `weekdays?`: integer[]; `monthly?`: object — v9.16, for frequency monthly: {type: nth_weekday, nth 1-4, weekday 0-6, offset_days 0-27} | {type: last_weekday, weekday} | {type: day, day 1-31}, plus months [1-12] (empty = every month); `window_start?`: string; `window_minutes?`: integer; `timezone?`: string; `concurrency?`: integer; `stop_after_failures?`: integer; `use_rings?`: boolean — v9.16: Test, then Pilot, then Production - each ring only after the one before succeeded; `ring_gap_days?`: integer — 0 = one ring after the other inside the same window; n = n days later at the same time; `ha_order?`: boolean — v9.16: machines of the same HA set one at a time, the next only after the one before is patched and connected again  

**`POST /api/v1/patching/schedules/preview`** — The next `count` maintenance windows of a schedule definition (start / end in UTC and the local start in its time zone, DST-aware) and a one-line description. v9.16: monthly rules, and `blackout` = the name of the blackout a window touches (that window will be skipped). 422 for an unknown time zone, bad window or rule.  
Access: signed-in user.  
Parameters: body: `frequency?`: string; `weekdays?`: integer[]; `monthly?`: object; `window_start?`: string; `window_minutes?`: integer; `timezone?`: string; `count?`: integer  

**`DELETE /api/v1/patching/schedules/{sid}`** — Deletes a schedule (admin; audited). Batches it already created are kept.  
Access: signed-in user.  
Parameters: `sid` (path, integer)  

**`PUT /api/v1/patching/schedules/{sid}`** — Replaces a schedule's definition (admin; audited); the next run is recomputed.  
Access: signed-in user.  
Parameters: `sid` (path, integer); body: `agents?`: string[]; `group_ids?`: integer[]; `all?`: boolean; `os?`: string; `name`: string; `enabled?`: boolean; `params?`: object; `frequency?`: string; `weekdays?`: integer[]; `monthly?`: object — v9.16, for frequency monthly: {type: nth_weekday, nth 1-4, weekday 0-6, offset_days 0-27} | {type: last_weekday, weekday} | {type: day, day 1-31}, plus months [1-12] (empty = every month); `window_start?`: string; `window_minutes?`: integer; `timezone?`: string; `concurrency?`: integer; `stop_after_failures?`: integer; `use_rings?`: boolean — v9.16: Test, then Pilot, then Production - each ring only after the one before succeeded; `ring_gap_days?`: integer — 0 = one ring after the other inside the same window; n = n days later at the same time; `ha_order?`: boolean — v9.16: machines of the same HA set one at a time, the next only after the one before is patched and connected again  

**`GET /api/v1/patching/timezones`** — The IANA time zones the server can schedule in (sorted).  
Access: signed-in user.  

### Alert settings

**`POST /api/v1/alerting/custom-rules`** — Creates the installation's own threshold rule: feature, metric (one of that feature's metrics in the overview), comparison (>=, >, <=, <), threshold, for_minutes (the average of that many minutes is compared; 1 to 1440), severity 1-5, scope {kind: all} or {kind: agents, names}. It is checked with every detection sweep (once a minute by default); each machine / site / web server over the limit raises one alert, repeated at most every 30 minutes. 400 with the reason in words for an invalid rule. Admin only; audited.  
Access: admin.  
Parameters: body: `name?`: string; `feature`: string; `metric`: string; `op?`: string; `threshold`: number; `for_minutes?`: integer; `severity?`: integer; `scope?`: object; `enabled?`: boolean  

**`DELETE /api/v1/alerting/custom-rules/{rule_id}`** — Deletes a custom threshold rule and its own delivery settings. Alerts it raised stay in the SOC feed.  
Access: admin.  
Parameters: `rule_id` (path, integer)  

**`PUT /api/v1/alerting/custom-rules/{rule_id}`** — Changes a custom threshold rule (same fields as creating one). 404 unknown, 400 invalid. Admin only.  
Access: admin.  
Parameters: `rule_id` (path, integer); body: `name?`: string; `feature`: string; `metric`: string; `op?`: string; `threshold`: number; `for_minutes?`: integer; `severity?`: integer; `scope?`: object; `enabled?`: boolean  

**`GET /api/v1/alerting/deliveries`** — The delivery history, newest first: for every alert since 9.18 {at, rule_id, feature, agent, entity, severity, subject, test, skipped (why nothing was sent), results [{to, type, via, ok, error}]}. Filters: feature, rule_id.  
Access: signed-in user.  
Parameters: `limit` (query, integer, default 100); `feature` (query, string); `rule_id` (query, string)  

**`POST /api/v1/alerting/groups`** — Creates a recipient group: a name and its members [{kind: channel, id} | {kind: email, value}] (a group cannot hold another group). 409 when the name is taken; 400 for an unknown channel or a malformed address. Admin only.  
Access: admin.  
Parameters: body: `name`: string; `description?`: string; `members?`: object[]  

**`DELETE /api/v1/alerting/groups/{group_id}`** — Deletes a recipient group. Refused (409, with where) while an alert setting still sends to it. Admin only.  
Access: admin.  
Parameters: `group_id` (path, integer)  

**`PUT /api/v1/alerting/groups/{group_id}`** — Replaces a recipient group's name, description and members. 404 unknown, 409 name taken. Admin only.  
Access: admin.  
Parameters: `group_id` (path, integer); body: `name`: string; `description?`: string; `members?`: object[]  

**`GET /api/v1/alerting/overview`** — Everything the Alert settings page shows: features [{id, label, rules [{rule_id, name, description, severity, enabled, params (its thresholds), policy (what is saved for this rule), effective (the settings in force with `from` = the level each comes from), fired (how often since the server started)}], custom [the feature's own threshold rules], policy, metrics (what a custom rule can watch)}], global_policy, groups, templates (built-in ones are marked), channels (receivers of the Channels tab), senders (sender accounts, without credentials), placeholders, legacy {active: nothing is saved here so the .env channels are used, channels}, and min_severity_default. Built-in templates are created on the first call.  
Access: admin.  

**`PUT /api/v1/alerting/policy/{kind}`** — Saves the delivery settings of one level: kind global (all features), feature/{feature id} or rule/{rule id}. Every field replaces what was saved; a field sent as null (or left out) means "as the level above": notify, min_severity (1-5), recipients [{kind: group|channel|email, id|value}], sender_account_id (an e-mail sender account), template_id, cooldown_minutes (0-10080). A level with every field empty is removed. Returns the saved level and the settings now in force. 400 for an unknown group, channel, sender or template or a malformed address; 404 for an unknown feature or rule. Admin only; audited (receivers as counts, not addresses).  
Access: admin.  
Parameters: `kind` (path, string); `scope_id` (query, string); body: `notify?`: boolean; `min_severity?`: integer; `recipients?`: object[]; `sender_account_id?`: integer; `template_id?`: integer; `cooldown_minutes?`: integer  

**`PUT /api/v1/alerting/policy/{kind}/{scope_id}`** — Saves the delivery settings of one level: kind global (all features), feature/{feature id} or rule/{rule id}. Every field replaces what was saved; a field sent as null (or left out) means "as the level above": notify, min_severity (1-5), recipients [{kind: group|channel|email, id|value}], sender_account_id (an e-mail sender account), template_id, cooldown_minutes (0-10080). A level with every field empty is removed. Returns the saved level and the settings now in force. 400 for an unknown group, channel, sender or template or a malformed address; 404 for an unknown feature or rule. Admin only; audited (receivers as counts, not addresses).  
Access: admin.  
Parameters: `kind` (path, string); `scope_id` (path, string); body: `notify?`: boolean; `min_severity?`: integer; `recipients?`: object[]; `sender_account_id?`: integer; `template_id?`: integer; `cooldown_minutes?`: integer  

**`POST /api/v1/alerting/templates`** — Creates a message template for one feature or for all (feature "all"): name, subject and text with the placeholders of GET /alerting/overview. 400 for an unknown placeholder (it would be sent as text) or feature.  
Access: admin.  
Parameters: body: `name`: string; `feature?`: string; `subject`: string; `body`: string  

**`POST /api/v1/alerting/templates/preview`** — Renders a subject and text with sample values (nothing is sent): {subject, body, problem}. `problem` names an unknown placeholder.  
Access: signed-in user.  
Parameters: body: `subject`: string; `body`: string; `feature?`: string  

**`DELETE /api/v1/alerting/templates/{template_id}`** — Deletes one of the installation's own templates. 409 for a built-in one, and while a setting still uses it.  
Access: admin.  
Parameters: `template_id` (path, integer)  

**`PUT /api/v1/alerting/templates/{template_id}`** — Changes one of the installation's own templates. A built-in template cannot be changed (409) - copy it.  
Access: admin.  
Parameters: `template_id` (path, integer); body: `name`: string; `feature?`: string; `subject`: string; `body`: string  

**`POST /api/v1/alerting/test`** — Sends ONE test message, marked [TEST], for a level (global, feature/{id} or rule/{id}): to `recipients` when given (so a list can be tried before it is saved), else to the receivers in force for that level, with the template and sender in force. Returns {subject, results [{to, type, via, ok, error}], skipped} - a receiver that could not be reached is listed with the reason; nothing is reported as sent that was not. 400 when there is no receiver. Admin only; in the history marked as a test.  
Access: admin.  
Parameters: body: `kind?`: string; `scope_id?`: string; `recipients?`: object[]  

### EDR

**`POST /api/v1/edr/hunt`** — Run a hunt. Each condition is a {field, op, value} on an allow-listed field only - nothing typed becomes SQL. Returns {source, columns, rows, count, returned, truncated}. 400 names the bad condition in words. A user limited to some machines must set `agent` to one of theirs. v9.19.0.  
Access: signed-in user.  
Parameters: body: `source`: string; `conditions?`: object[]; `match?`: string; `hours?`: number; `agent?`: string; `limit?`: integer  

**`GET /api/v1/edr/hunt/catalog`** — What a hunt can query: every source (processes, network, files, USB, sign-ins), its fields and the operators each field allows, and the columns the result shows. Plus the saved queries. v9.19.0.  
Access: signed-in user.  

**`POST /api/v1/edr/hunt/saved`** — Save a hunt so it can be run again. The conditions are validated the same way as running one. v9.19.0.  
Access: signed-in user.  
Parameters: body: `name`: string; `description?`: string; `source`: string; `conditions?`: object[]; `match?`: string  

**`DELETE /api/v1/edr/hunt/saved/{query_id}`** — Delete a saved hunt. v9.19.0.  
Access: signed-in user.  
Parameters: `query_id` (path, integer)  

**`POST /api/v1/edr/isolate`** — Cut ALL of a machine's network traffic except the RADIS management channel (loopback, the broker/server, DNS, and anything in `allow`). `auto_release_minutes` makes the host release itself after that time - a safety net against a mistaken isolation. Sends `isolate_host` over MQTT, records the state and a response action, audits as `edr.isolate`. 404 unknown agent; an offline agent gives result `offline` (HTTP 200, recorded, not isolated). Needs write on Response actions and the agent in scope. The agent itself stays reachable, so Release always works once the host answers again.  
Access: signed-in user.  
Parameters: body: `agent_name`: string; `allow?`: string[]; `auto_release_minutes?`: integer; `reason?`: string  

**`GET /api/v1/edr/isolation`** — Every machine that is isolated now, with when and by whom. v9.19.0.  
Access: signed-in user.  

**`GET /api/v1/edr/isolation/{agent_name}`** — Whether one machine is isolated, what is kept reachable, and when it auto-releases. v9.19.0.  
Access: signed-in user.  
Parameters: `agent_name` (path, string)  

**`GET /api/v1/edr/quarantine`** — Files in the vault across the fleet (or one machine), newest first: where each came from, its hash and whether it is still quarantined or was restored. v9.19.0.  
Access: signed-in user.  
Parameters: `agent` (query, string); `status` (query, string); `limit` (query, integer, default 100)  

**`POST /api/v1/edr/quarantine`** — Move a file on a machine into its protected vault (the file stays on the endpoint; nothing is uploaded). With `sha256` the agent refuses if the file's hash is not that, so a swapped file is never taken by mistake. Records the vault entry and a response action, audits as `edr.quarantine`. The agent never quarantines its own program, a directory or a system-critical file (reported as an error). 404 unknown agent; offline/failed give HTTP 200 with the reason. Needs write on Response actions and the agent in scope.  
Access: signed-in user.  
Parameters: body: `agent_name`: string; `path`: string; `sha256?`: string; `reason?`: string; `from_alert_id?`: integer  

**`POST /api/v1/edr/quarantine/{qid}/restore`** — Put a quarantined file back where it was (or at `restore_path`), with its original permissions. Refused by the agent if a file is now at the target unless `overwrite`. Audited as `edr.restore`. 404 unknown entry; 409 if it is not currently quarantined. v9.19.0.  
Access: signed-in user.  
Parameters: `qid` (path, integer); body: `overwrite?`: boolean; `restore_path?`: string  

**`POST /api/v1/edr/release`** — Lift isolation: remove the firewall lock so the machine is back on the network. An offline agent stays isolated and the result is `offline` (try again when it reconnects). Audited as `edr.release`. v9.19.0.  
Access: signed-in user.  
Parameters: body: `agent_name`: string; `reason?`: string  

**`GET /api/v1/edr/storyline/{alert_id}`** — One picture of an alert: the process behind it, that process's tree (parents and children), the network connections and file activity around it, the response actions taken, and a single time-ordered trail. Reads the stored events; nothing live. 404 unknown alert. A user limited to some machines can only open an alert on one of theirs. v9.19.0.  
Access: signed-in user.  
Parameters: `alert_id` (path, integer)  

### Endpoint protection

**`GET /api/v1/epp/detections`** — Findings of the agents, newest first, with filters (`status=open` means new + investigating; `q` searches file, rule, machine and hash). Returns {detections, count}. Limited to the user's machines. v9.20.0.  
Access: signed-in user.  
Parameters: `status` (query, string) — open | new | investigating | resolved | false_positive; `severity` (query, string); `engine` (query, string); `agent` (query, string); `q` (query, string); `limit` (query, integer, default 100); `offset` (query, integer, default 0)  

**`PATCH /api/v1/epp/detections`** — Change the handling of one or several detections: status (new, investigating, resolved, false_positive), owner ("me" = yourself, "" = nobody) and the analyst note. Taking a detection that is new sets it to investigating. Audited as `epp.detection.update`. 400 bad status, 403 a machine outside your scope. v9.20.0.  
Access: signed-in user.  
Parameters: body: `ids`: integer[]; `status?`: string; `owner?`: string — "" clears the owner; "me" = the caller; `note?`: string  

**`GET /api/v1/epp/detections/{did}`** — One detection with its evidence: the finding, where else in the fleet the same file hash was found, and the response actions taken on that machine from 5 minutes before it to 24 hours after. 404 unknown. v9.20.0.  
Access: signed-in user.  
Parameters: `did` (path, integer)  

**`GET /api/v1/epp/exclusions`** — Every exclusion (folder, file hash, process name) with its policy, reason, who added it and when it expires; expired ones are marked. v9.20.0.  
Access: signed-in user.  

**`POST /api/v1/epp/exclusions`** — Add an exclusion. kind path: a folder (absolute) the agents do not scan - folders every user can write to (/tmp, Downloads, Temp, a whole drive, all of /home or C:\Users) are refused; kind hash: a SHA-256 never reported; kind process: a program name the ransomware response never kills. A reason is required. Audited as `epp.exclusion.add`. 400 says why a value is refused. v9.20.0.  
Access: signed-in user.  
Parameters: body: `kind`: string; `value`: string; `policy_id?`: integer; `reason`: string; `expires_days?`: integer  

**`DELETE /api/v1/epp/exclusions/{eid}`** — Remove an exclusion. Audited as `epp.exclusion.delete`. 404 unknown. v9.20.0.  
Access: signed-in user.  
Parameters: `eid` (path, integer)  

**`GET /api/v1/epp/hashes`** — Your hash blocklist, newest first, and how many malicious file hashes the threat-intelligence feeds add to it for the agents. v9.20.0.  
Access: signed-in user.  

**`POST /api/v1/epp/hashes`** — Add SHA-256 hashes to the blocklist (one, or a pasted / uploaded list; "hash,name" per line is accepted). Returns how many were added, were there already, or are not a SHA-256. Audited as `epp.hash.add`; the agents receive the list in the background. v9.20.0.  
Access: signed-in user.  
Parameters: body: `hashes`: string[] — "<sha256>" or "<sha256>,<name>" per entry; `name?`: string  

**`DELETE /api/v1/epp/hashes/{hid}`** — Take a hash off the blocklist. Audited as `epp.hash.delete`. 404 unknown. v9.20.0.  
Access: signed-in user.  
Parameters: `hid` (path, integer)  

**`GET /api/v1/epp/machines`** — Every machine with its policy and state: off, audit, protect, out_of_date (the agent runs an older policy than the current one) or not_reported (no answer yet: offline or an agent before 9.20), plus what its agent reported (YARA available, rules loaded, rule errors, files checked) and its open detections. v9.20.0.  
Access: signed-in user.  

**`POST /api/v1/epp/machines/{agent_name}/push`** — Send this machine its policy now and return what the agent answered ({delivered, result | error}). 404 unknown agent. v9.20.0.  
Access: signed-in user.  
Parameters: `agent_name` (path, string)  

**`POST /api/v1/epp/machines/{agent_name}/scan`** — Scan a file or folder on the machine now (at most 2,000 files and 90 seconds). Findings are reported like any other detection and, with `quarantine`, files matching a hash / pattern / YARA rule are quarantined. Returns {ok, files, detections, truncated} or {ok: false, error}. Audited as `epp.scan`. 404 unknown agent. v9.20.0.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); body: `path`: string; `quarantine?`: boolean  

**`POST /api/v1/epp/mitigate`** — Several response actions on one or several detections in one step. `actions` is any of: kill (the process of the detection, or every process running the file), quarantine (the file), blocklist (the file's hash, for every machine), isolate (the machine; it releases itself after `isolate_minutes`), resolve. They run in that order; one failing does not stop the rest. Returns per detection a list of {action, ok, text}. Each agent command is recorded as a response action and the whole call is audited as `epp.mitigate`. Needs write on Endpoint protection and on Response actions; 403 for a machine outside your scope; 400 unknown action. v9.20.0.  
Access: signed-in user.  
Parameters: body: `ids`: integer[]; `actions`: string[]; `reason?`: string; `isolate_minutes?`: integer  

**`GET /api/v1/epp/overview`** — The numbers of the overview for the last `days`: detections (total, handled by the agents themselves, open, open critical, oldest open), mean seconds from detection to response, detections per day by severity, by engine, machines with open detections, and protection coverage (machines per state). Limited to the user's machines. v9.20.0.  
Access: signed-in user.  
Parameters: `days` (query, integer, default 14)  

**`GET /api/v1/epp/policies`** — Every policy with its settings, mode (off / audit / protect), groups and number of machines, plus the agent groups to choose from and whether the caller may change them. The Default policy is created on first use with mode off. v9.20.0.  
Access: signed-in user.  

**`POST /api/v1/epp/policies`** — Create a policy for some agent groups. A group can be in one policy only (409). Audited as `epp.policy.create`; the machines of its groups receive it in the background. 400 bad settings / mode. v9.20.0.  
Access: signed-in user.  
Parameters: body: `name`: string; `description?`: string; `mode?`: string; `settings?`: object; `group_ids?`: integer[]  

**`DELETE /api/v1/epp/policies/{pid}`** — Delete a policy; its machines fall back to the Default policy. The Default policy cannot be deleted (400). Audited as `epp.policy.delete`. v9.20.0.  
Access: signed-in user.  
Parameters: `pid` (path, integer)  

**`PUT /api/v1/epp/policies/{pid}`** — Save a policy: name, mode, settings, groups. The version goes up by one and the old state stays in the history. Audited as `epp.policy.update` with what changed; the agents receive it in the background. 404 unknown, 409 name or group clash, 400 bad settings. v9.20.0.  
Access: signed-in user.  
Parameters: `pid` (path, integer); body: `name`: string; `description?`: string; `mode?`: string; `settings?`: object; `group_ids?`: integer[]  

**`GET /api/v1/epp/policies/{pid}/audit-preview`** — Before switching a policy to Protect: how many detections of the last `days` on its machines were only reported (the agent would have acted on them), and how many of those were later marked false positive. v9.20.0.  
Access: signed-in user.  
Parameters: `pid` (path, integer); `days` (query, integer, default 14)  

**`GET /api/v1/epp/policies/{pid}/versions`** — The saved versions of a policy, newest first: who, when, what changed. v9.20.0.  
Access: signed-in user.  
Parameters: `pid` (path, integer)  

**`POST /api/v1/epp/policies/{pid}/versions/{version}/restore`** — Put an earlier version of a policy back (mode and settings; name and groups stay). It is saved as a new version. Audited as `epp.policy.restore`. 404 unknown policy or version. v9.20.0.  
Access: signed-in user.  
Parameters: `pid` (path, integer); `version` (path, integer)  

**`GET /api/v1/epp/rules`** — Every scan rule (pattern and YARA) with its detections and false positives of the last 30 days, and whether the RADIS server itself can check YARA syntax. v9.20.0.  
Access: signed-in user.  

**`POST /api/v1/epp/rules`** — Add a scan rule. kind pattern: JSON {strings: [{text|hex|regex}], condition: any|all|N, nocase, extensions}; kind yara: YARA source. 400 says what is wrong with the rule in words. Audited as `epp.rule.create`; the agents receive it in the background. v9.20.0.  
Access: signed-in user.  
Parameters: body: `name`: string; `kind`: string; `severity?`: integer; `body`: string; `enabled?`: boolean  

**`POST /api/v1/epp/rules/import-yara`** — Import a .yar file. Every rule is checked alone; with `dry_run` (default) the answer only lists the valid rules and the ones with errors. Without it the valid rules that do not exist yet (by name) are added, switched OFF, so they can be enabled one by one. Audited as `epp.rule.import`. v9.20.0.  
Access: signed-in user.  
Parameters: body: `text`: string; `file_name?`: string; `dry_run?`: boolean  

**`POST /api/v1/epp/rules/test`** — Check a rule and try it on a pasted sample, without saving it or sending it anywhere. Returns {valid, error} and, when valid, {matched, strings_found, strings_total, note}. A YARA rule can only be tried when the RADIS server has the YARA module (`matched` is null otherwise). v9.20.0.  
Access: signed-in user.  
Parameters: body: `kind`: string; `body`: string; `sample?`: string; `file_name?`: string  

**`DELETE /api/v1/epp/rules/{rid}`** — Delete one of your rules. Built-in rules cannot be deleted, only switched off (400). Audited as `epp.rule.delete`. v9.20.0.  
Access: signed-in user.  
Parameters: `rid` (path, integer)  

**`PUT /api/v1/epp/rules/{rid}`** — Change a rule. A built-in rule can only be switched on / off and have its severity changed (its text is kept). Audited as `epp.rule.update`. 404 unknown, 400 invalid rule. v9.20.0.  
Access: signed-in user.  
Parameters: `rid` (path, integer); body: `name`: string; `kind`: string; `severity?`: integer; `body`: string; `enabled?`: boolean  

### Phishing simulation

**`GET /api/v1/p/c/{token}`** — The tracked link in the email. Records the click and serves the campaign's landing page — either the instant teachable page, or a generic placeholder sign-in whose submit never transmits the password.  
Access: signed-in user.  
Parameters: `token` (path, string)  

**`GET /api/v1/p/o/{token}`** — Open-tracking pixel. Records that the recipient's mail client loaded the image, then returns a 1x1 transparent GIF. No authentication — this URL is embedded in the simulated email.  
Access: signed-in user.  
Parameters: `token` (path, string)  

**`GET /api/v1/p/r/{token}`** — Called when a recipient reports the email as phishing (e.g. via an organisation Report-Phishing button that points here). Records the report and shows a short thank-you page. No authentication.  
Access: signed-in user.  
Parameters: `token` (path, string)  

**`POST /api/v1/p/s/{token}`** — Called when a recipient submits the simulated sign-in form. It records ONLY that a submission happened and that the person was shown the lesson. The request body is never read: the typed password is discarded in the browser and there is nowhere here to store it. No authentication.  
Access: signed-in user.  
Parameters: `token` (path, string)  

**`GET /api/v1/p/t/{token}`** — The lesson assigned to one person, with its quiz. No authentication: the link is the key, like the tracked link. The right answers are not in the page; the quiz is graded by POST. v9.24.0.  
Access: signed-in user.  
Parameters: `token` (path, string)  

**`POST /api/v1/p/t/{token}`** — Grades the quiz of a lesson: `answers` are the chosen option numbers, one per question. Returns {right, total, needed, score, passed, marks [{right, answer, why}]}; the lesson is completed when it is passed. Only option numbers are accepted - there is nothing else to send. No authentication. v9.24.0.  
Access: signed-in user.  
Parameters: `token` (path, string); body: `answers?`: integer[]  

**`GET /api/v1/phish/audiences`** — Every saved audience with its recipient count and the departments present. An audience is a reusable list of your own people; it can never contain an address outside the verified domains.  
Access: signed-in user.  

**`POST /api/v1/phish/audiences`** — Creates an empty audience. For a domain audience, pass the verified internal domain; recipients are then added by upload or by a domain sync. Needs write on awareness.  
Access: signed-in user.  
Parameters: body: `name`: string; `source?`: string; `domain?`: string; `note?`: string; `entra_connector_id?`: integer; `directory_filter?`: string; `auto_sync?`: boolean  

**`DELETE /api/v1/phish/audiences/{audience_id}`** — Deletes an audience and its recipients. Campaigns already launched keep their own target snapshot, so results are not lost. Needs write on awareness.  
Access: signed-in user.  
Parameters: `audience_id` (path, integer)  

**`GET /api/v1/phish/audiences/{audience_id}`** — One audience with its count and department list, plus a sample of its recipients (first 200).  
Access: signed-in user.  
Parameters: `audience_id` (path, integer)  

**`POST /api/v1/phish/audiences/{audience_id}/recipients`** — Adds people to an audience from JSON rows (same shape as the upload). External addresses are refused. Needs write on awareness and at least one verified domain.  
Access: signed-in user.  
Parameters: `audience_id` (path, integer); body: `rows?`: object[]  

**`POST /api/v1/phish/audiences/{audience_id}/sync`** — Makes a directory audience match Microsoft 365 now: people who joined are added, people who left are removed, names / departments / managers are updated. Disabled accounts, guests, accounts without a mailbox and every address outside the verified domains are left out and counted. Returns {added, updated, removed, total, skipped, note}; 400 with Microsoft's reason when the directory cannot be read (the audience is then left as it was). Also runs by itself once a day. Needs write on awareness. Audited. v9.24.0.  
Access: signed-in user.  
Parameters: `audience_id` (path, integer)  

**`POST /api/v1/phish/audiences/{audience_id}/upload`** — Imports people into an audience from an uploaded CSV or XLSX. Every address is checked against the verified domains: external ones are refused and returned in `rejected`, never stored. Returns how many were added, rejected and were duplicates. Needs write on awareness and at least one verified domain.  
Access: signed-in user.  
Parameters: `audience_id` (path, integer)  

**`GET /api/v1/phish/campaigns`** — Every campaign with its status and headline numbers (sent, opened, clicked, reported).  
Access: signed-in user.  

**`POST /api/v1/phish/campaigns`** — Creates a draft campaign. Nothing is sent now — launch is a separate, explicit step. Needs write.  
Access: signed-in user.  
Parameters: body: `name`: string; `audience_id?`: integer; `template_id?`: integer; `landing_page_id?`: integer; `account_id?`: integer; `auto_train?`: boolean; `spread?`: boolean; `start_at?`: string; `run_days?`: integer; `spread_minutes?`: integer; `window_start?`: integer; `window_end?`: integer; `weekdays_only?`: boolean; `timezone?`: string  

**`DELETE /api/v1/phish/campaigns/{campaign_id}`** — Deletes a campaign that has not been launched (draft or scheduled) and its targets. A running or completed campaign is kept so its results survive. Needs write on awareness.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer)  

**`GET /api/v1/phish/campaigns/{campaign_id}`** — One campaign with its full configuration and current status.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer)  

**`PATCH /api/v1/phish/campaigns/{campaign_id}`** — Edits a draft or scheduled campaign. A running or completed campaign cannot be edited. Changing the audience, template, landing page or sending account clears an approval (v9.24.0); the name and the timing do not. Needs write.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer); body: `name`: string; `audience_id?`: integer; `template_id?`: integer; `landing_page_id?`: integer; `account_id?`: integer; `auto_train?`: boolean; `spread?`: boolean; `start_at?`: string; `run_days?`: integer; `spread_minutes?`: integer; `window_start?`: integer; `window_end?`: integer; `weekdays_only?`: boolean; `timezone?`: string  

**`POST /api/v1/phish/campaigns/{campaign_id}/approve`** — Approves a campaign that waits for approval. 403 for the person who asked for the approval (four eyes: it takes a second person). After approval the campaign can be launched or scheduled; a campaign prepared by a recurring programme is started and sent at once. Needs write on awareness. Audited. v9.24.0.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer); body: `note?`: string  

**`POST /api/v1/phish/campaigns/{campaign_id}/cancel`** — Stops a running or scheduled campaign: no further emails are sent. Results collected so far are kept. Needs write on awareness.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer)  

**`GET /api/v1/phish/campaigns/{campaign_id}/export`** — Downloads one campaign's per-recipient results (e-mail status, opened, clicked, would submit, reported, outcome, why an e-mail was not sent) as xlsx or csv. Audited. v9.23.0.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer); `format` (query, string, default xlsx)  

**`POST /api/v1/phish/campaigns/{campaign_id}/launch`** — Launches a campaign now: re-verifies every recipient is inside the verified domains (refusing the whole run if any external address is present), snapshots the audience into tracked targets, plans when each e-mail goes out (spread and sending window, v9.23.0) and sends the ones that are due at once; the scheduler sends the rest at their time. Returns {targets, sent, failed, planned, remaining, errors}. Needs write on awareness.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer)  

**`GET /api/v1/phish/campaigns/{campaign_id}/preview`** — The rendered lure email for a sample recipient (merge fields filled, a demo token in the link). Lets an admin see exactly what will be sent before launching.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer)  

**`POST /api/v1/phish/campaigns/{campaign_id}/reject`** — Rejects a campaign that waits for approval; `note` (required) says why. Nothing is sent. The author can change it and ask again. Needs write on awareness. Audited. v9.24.0.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer); body: `note?`: string  

**`POST /api/v1/phish/campaigns/{campaign_id}/request-approval`** — Asks for a campaign to be approved. It must be a complete draft (audience, template, landing page, sending account). Another person with write access then approves or rejects it; the person who asked cannot approve their own campaign. Any later edit clears the approval. Needs write on awareness. Audited. v9.24.0.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer); body: `note?`: string  

**`GET /api/v1/phish/campaigns/{campaign_id}/results`** — The engagement funnel (sent, opened, clicked, submitted, reported) with rates, and the per-recipient table with each person's outcome. There is no column for a typed password — only whether a submit happened.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer)  

**`POST /api/v1/phish/campaigns/{campaign_id}/schedule`** — Schedules a draft campaign to start by itself at `start_at` (ISO date and time with offset; must be in the future). Nothing is sent now. At that time the scheduler makes the same checks a launch makes - including the refusal of any address outside the verified domains - and if one fails the campaign goes back to a draft with the reason on it (`last_error`). 400 when the campaign is incomplete or the time is not in the future. Needs write on awareness. Audited. v9.23.0.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer); body: `start_at`: string  

**`POST /api/v1/phish/campaigns/{campaign_id}/send`** — Sends again to the recipients of a campaign that have not been sent yet: still waiting, or refused by the mail provider earlier (also for a campaign an older version marked completed although nothing went out). Recipients already sent are never sent twice. Returns {sent, failed, remaining, errors [{reason, count}]}; 400 with the reason when nothing can be sent at all. Needs write on awareness.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer)  

**`POST /api/v1/phish/campaigns/{campaign_id}/targets/{target_id}/report`** — Marks one recipient as having reported the simulation (for teams without the Report-Phishing add-in, an analyst records it here). Needs write on awareness.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer); `target_id` (path, integer)  

**`POST /api/v1/phish/campaigns/{campaign_id}/unschedule`** — Turns a scheduled campaign back into a draft; it will not start by itself. 400 unless it is scheduled. Needs write on awareness. Audited. v9.23.0.  
Access: signed-in user.  
Parameters: `campaign_id` (path, integer)  

**`GET /api/v1/phish/directories`** — The Microsoft 365 / Entra ID directories an audience can follow: the connectors under Identity > Entra ID ({id, name, tenant_domain, enabled, last_test_ok}). The app registration of the chosen connector needs the application permission User.Read.All. v9.24.0.  
Access: signed-in user.  

**`GET /api/v1/phish/landing-pages`** — Every landing page (built-in and custom). kind instant goes straight to the lesson; kind login_reveal shows a generic placeholder sign-in that measures who would submit, then the lesson — credential-safe.  
Access: signed-in user.  

**`POST /api/v1/phish/landing-pages`** — Creates a custom landing page. A login_reveal page only ever measures that a submission happened; the typed password is discarded in the browser and never stored. Needs write on awareness.  
Access: signed-in user.  
Parameters: body: `name`: string; `kind?`: string; `brand?`: string; `heading?`: string; `lesson_html?`: string  

**`DELETE /api/v1/phish/landing-pages/{landing_id}`** — Deletes a custom landing page. Built-in pages cannot be deleted. Needs write on awareness.  
Access: signed-in user.  
Parameters: `landing_id` (path, integer)  

**`PATCH /api/v1/phish/landing-pages/{landing_id}`** — Updates a custom landing page. Built-in pages cannot be edited. Needs write on awareness.  
Access: signed-in user.  
Parameters: `landing_id` (path, integer); body: `name`: string; `kind?`: string; `brand?`: string; `heading?`: string; `lesson_html?`: string  

**`GET /api/v1/phish/lessons`** — The lesson library: four built-in lessons (read-only) and the organisation's own. {lessons [{id, title, topic credential|link|attachment|general, summary, minutes, builtin, questions_count, needed (right answers to pass)}]}. A clicker gets the organisation's own lesson for the topic if there is one. v9.24.0.  
Access: signed-in user.  

**`POST /api/v1/phish/lessons`** — Creates a lesson: title, topic, text (HTML) and 1-12 questions, each with 2-6 options and the index of the right one. 400 says which question is wrong and why. Needs write on awareness. Audited. v9.24.0.  
Access: signed-in user.  
Parameters: body: `title`: string; `topic?`: string; `summary?`: string; `body_html?`: string; `questions?`: object[]; `minutes?`: integer  

**`DELETE /api/v1/phish/lessons/{lesson_id}`** — Deletes one of the organisation's own lessons. 400 for a built-in lesson, and while somebody still has the lesson open (it would leave them with a dead link). Needs write on awareness. Audited. v9.24.0.  
Access: signed-in user.  
Parameters: `lesson_id` (path, integer)  

**`GET /api/v1/phish/lessons/{lesson_id}`** — One lesson with its text and questions (the right answers included - this is the editor's view, not what a learner is sent). v9.24.0.  
Access: signed-in user.  
Parameters: `lesson_id` (path, integer)  

**`PUT /api/v1/phish/lessons/{lesson_id}`** — Changes one of the organisation's own lessons. Built-in lessons are read-only (400). Needs write. Audited. v9.24.0.  
Access: signed-in user.  
Parameters: `lesson_id` (path, integer); body: `title`: string; `topic?`: string; `summary?`: string; `body_html?`: string; `questions?`: object[]; `minutes?`: integer  

**`GET /api/v1/phish/overview`** — The awareness dashboard: organisation click rate and report rate across all sent campaigns, repeat clicker count, people enrolled, department count, the click-rate trend over recent campaigns, the riskiest departments, and the most recent campaigns with their per-campaign numbers. v9.21.0.  
Access: signed-in user.  

**`GET /api/v1/phish/programs`** — The recurring programmes: each creates and sends a campaign to its audience every week, month or quarter, rotating through its templates. Returns {programs [{id, name, every, next_run_at, schedule (in words), runs, last_campaign_id, last_run_at, last_error, enabled, ...}], scheduler {last_tick, last_error}}. v9.23.0.  
Access: signed-in user.  

**`POST /api/v1/phish/programs`** — Creates a recurring programme. Nothing is sent now: the first campaign starts at `next_run_at`, then every week / month / quarter. Every run makes the same checks a launch makes and refuses any address outside the verified domains. 400 with the reason for an unknown audience, template, landing page or sending account, or an unusable schedule. Needs write on awareness. Audited. v9.23.0.  
Access: signed-in user.  
Parameters: body: `name`: string; `audience_id`: integer; `template_ids`: integer[]; `landing_page_id`: integer; `account_id`: integer; `every?`: string; `next_run_at`: string; `spread_minutes?`: integer; `window_start?`: integer; `window_end?`: integer; `weekdays_only?`: boolean; `timezone?`: string; `enabled?`: boolean  

**`DELETE /api/v1/phish/programs/{program_id}`** — Deletes a programme. The campaigns it created and their results are kept. Needs write. Audited. v9.23.0.  
Access: signed-in user.  
Parameters: `program_id` (path, integer)  

**`PUT /api/v1/phish/programs/{program_id}`** — Changes a programme (also pauses or resumes it with `enabled`). Campaigns it already created are not touched. Needs write on awareness. Audited. v9.23.0.  
Access: signed-in user.  
Parameters: `program_id` (path, integer); body: `name`: string; `audience_id`: integer; `template_ids`: integer[]; `landing_page_id`: integer; `account_id`: integer; `every?`: string; `next_run_at`: string; `spread_minutes?`: integer; `window_start?`: integer; `window_end?`: integer; `weekdays_only?`: boolean; `timezone?`: string; `enabled?`: boolean  

**`GET /api/v1/phish/readiness`** — The setup checklist: what still has to be set before a campaign can be sent. Returns {ready, checks [{key domains|public_url|sender|audience, ok, title, state, fix, where settings|alerts|audiences}], warning (the public base URL does not end in /api/v1)}. Each `fix` says in words what to do and where. v9.22.0.  
Access: signed-in user.  

**`POST /api/v1/phish/report-mailbox/check`** — Reads the report-phishing mailbox now and marks the simulations forwarded to it as reported. Returns {messages, reported, already, other (forwarded messages that are not a simulation), note}; 400 with the reason when no mailbox is set or Microsoft 365 refuses (the app needs the application permission Mail.Read). Also runs by itself every five minutes. Needs write on awareness. Audited. v9.24.0.  
Access: signed-in user.  

**`GET /api/v1/phish/reports`** — The management view: {summary {score 0-100, level, distribution {high, medium, low}, click / submit / report rates, click_rate_change between the last two campaigns, repeat_clickers, reporters, method (how the score is calculated, in words)}, departments (riskiest first), trend (per campaign, oldest first), top_people (the 10 highest scores)}. Only e-mails that were really sent count. v9.23.0.  
Access: signed-in user.  

**`GET /api/v1/phish/reports/export`** — Downloads the report. format=pdf: the executive report (summary, trend, departments, the 25 people to coach first, how the score is calculated). format=xlsx: an Excel workbook with the sheets Summary, People, Departments and Campaigns. format=csv: the people list, with the same filters as /reports/people. The files name individual employees: the download is audited. v9.23.0.  
Access: signed-in user.  
Parameters: `format` (query, string, default xlsx); `q` (query, string); `department` (query, string); `level` (query, string); `repeat` (query, boolean, default False)  

**`GET /api/v1/phish/reports/people`** — The risk score of every person who was sent a simulation, highest first. Filters: q (name or e-mail), department, level (high | medium | low), repeat (clicked in two or more simulations). Returns {total, items [{email, name, department, score, level, change, simulations, clicked, submitted, reported, repeat_clicker, last_outcome, last_campaign, last_at, trend (points of the last six, oldest first)}], departments (for the filter)}. v9.23.0.  
Access: signed-in user.  
Parameters: `q` (query, string); `department` (query, string); `level` (query, string); `repeat` (query, boolean, default False); `limit` (query, integer, default 50); `offset` (query, integer, default 0)  

**`GET /api/v1/phish/reports/person`** — One person's score and every simulation they were sent (campaign, date, what they did, points), oldest first. 404 when the address was never sent a simulation. v9.23.0.  
Access: signed-in user.  
Parameters: `email` (query, string, required)  

**`GET /api/v1/phish/senders`** — The channel accounts that can send a simulation — only the real e-mail channels (gmail, outlook365). Reuses the accounts already registered under Alerts / channel accounts; credentials are never returned.  
Access: signed-in user.  

**`GET /api/v1/phish/settings`** — The module settings: the verified sending domains (the only domains a recipient may belong to) and the public base URL; and since v9.24.0 require_approval (a second person approves before anything is sent), training_enabled / training_due_days / reminder_days / reminder_max, notify_managers, and the report mailbox (report_mailbox, report_account_id, with the result of its last check).  
Access: signed-in user.  

**`PUT /api/v1/phish/settings`** — Saves the settings. Domains are normalised to lower-case without a leading @; a domain not listed can never be imported or sent to. v9.24.0 fields are optional and keep their value when left out. 400 with the reason for a public base URL without http(s)://, numbers out of range, a report mailbox outside the verified domains or a report account that is not Microsoft 365. Switching approval on or off is audited. Needs write.  
Access: signed-in user.  
Parameters: body: `verified_domains?`: string[]; `public_base_url?`: string; `require_approval?`: boolean; `training_enabled?`: boolean; `training_due_days?`: integer; `reminder_days?`: integer; `reminder_max?`: integer; `notify_managers?`: boolean; `report_mailbox?`: string; `report_account_id?`: integer  

**`GET /api/v1/phish/templates`** — Every lure template (built-in and custom) with its category, difficulty and sender line.  
Access: signed-in user.  

**`POST /api/v1/phish/templates`** — Creates a custom lure template. The body may use merge fields ({{first_name}}, {{department}}, ...) and must contain one {{link}} placeholder for the tracked link. Needs write on awareness.  
Access: signed-in user.  
Parameters: body: `name`: string; `category?`: string; `difficulty?`: string; `from_name?`: string; `from_subject?`: string; `body_html?`: string; `landing_kind?`: string  

**`DELETE /api/v1/phish/templates/{template_id}`** — Deletes a custom template. Built-in templates cannot be deleted. Needs write on awareness.  
Access: signed-in user.  
Parameters: `template_id` (path, integer)  

**`PATCH /api/v1/phish/templates/{template_id}`** — Updates a custom template. Built-in templates cannot be edited (copy one instead). Needs write.  
Access: signed-in user.  
Parameters: `template_id` (path, integer); body: `name`: string; `category?`: string; `difficulty?`: string; `from_name?`: string; `from_subject?`: string; `body_html?`: string; `landing_kind?`: string  

**`POST /api/v1/phish/test-email`** — Sends ONE simulated e-mail to one address inside the verified domains, exactly as a campaign would send it (same account, same template, same headers; subject prefixed [TEST]), to check the sending account, the delivery and the public base URL before a real campaign. The link in it opens a page that only says the link works; nothing is recorded and no campaign is created. 400 with the mail provider's own reason when the send is refused, or when the address is outside the verified domains. Needs write on awareness. Audited. v9.22.1.  
Access: signed-in user.  
Parameters: body: `account_id`: integer; `template_id`: integer; `to`: string  

**`GET /api/v1/phish/training`** — Training at a glance: {summary {assigned, open, overdue, completed, completion_rate, people}, total, items [{id, email, name, department, lesson, reason clicked|submitted|manual, status open|overdue|completed, assigned_at, due_at, completed_at, score, attempts, reminders_sent, last_reminder_error, link}], lessons}. Filters: status, q (name or e-mail). v9.24.0.  
Access: signed-in user.  
Parameters: `status` (query, string); `q` (query, string); `limit` (query, integer, default 100); `offset` (query, integer, default 0)  

**`POST /api/v1/phish/training/assign`** — Assigns a lesson to one person by hand. Only to an address inside the verified domains; 400 when the person already has this lesson open. `account_id` is the e-mail account reminders are sent from. Needs write on awareness. Audited. v9.24.0.  
Access: signed-in user.  
Parameters: body: `email`: string; `lesson_id`: integer; `account_id?`: integer  

**`POST /api/v1/phish/training/{training_id}/remind`** — Sends one reminder e-mail for an open lesson now. 400 with the mail provider's reason when it is refused, when the lesson is already completed, or when no sending account is known for it. Needs write. Audited. v9.24.0.  
Access: signed-in user.  
Parameters: `training_id` (path, integer)  

### Patch policy

**`GET /api/v1/patching/blackouts`** — Blackout dates: name, first and last day (inclusive), `yearly`, note, who added it, and `state` (`past` | `now` | `coming`; a yearly one is never past). A schedule window that touches one of these days in the schedule's time zone is skipped; a manual start on such a day needs a confirmation.  
Access: signed-in user.  

**`POST /api/v1/patching/blackouts`** — Adds blackout days (admin; audited). `yearly` repeats the same days every year. 422 when the last day is before the first or the range is longer than 92 days.  
Access: signed-in user.  
Parameters: body: `name`: string; `start_date`: string; `end_date`: string; `yearly?`: boolean; `note?`: string  

**`DELETE /api/v1/patching/blackouts/{bid}`** — Deletes blackout days (admin; audited). Raises 404.  
Access: signed-in user.  
Parameters: `bid` (path, integer)  

**`PUT /api/v1/patching/blackouts/{bid}`** — Changes blackout days (admin; audited). Raises 404, 422 as for adding.  
Access: signed-in user.  
Parameters: `bid` (path, integer); body: `name`: string; `start_date`: string; `end_date`: string; `yearly?`: boolean; `note?`: string  

**`GET /api/v1/patching/exceptions`** — Patch exceptions, newest first: machine and / or update, reason, approver, last day, who recorded it, and `state` (`active` with `days_left`, `expired`, `ended`). Default: the active ones.  
Access: signed-in user.  
Parameters: `all` (query, boolean, default False) — also the expired and ended ones  

**`POST /api/v1/patching/exceptions`** — Records an exception (admin; audited): a machine (no update is installed on it by a batch or schedule), an update on every machine, or one update on one machine - until `expires_on` (at most 366 days ahead), with the reason and the approver. An excepted update is not installed, not counted as overdue, and is named in the job's log. Raises 422 when neither machine nor update is given, the day is in the past or too far ahead, or the machine is unknown.  
Access: signed-in user.  
Parameters: body: `agent_name?`: string — the machine; empty = every machine (then item_id is needed); `item_id?`: string — the KB / package; empty = every update of the machine; `reason`: string; `approver`: string — who approved the exception (a name or e-mail); `expires_on`: string  

**`POST /api/v1/patching/exceptions/{eid}/end`** — Ends an exception today (admin; audited). From the next run the machine / update is patched again. Raises 404, 409 when it has already ended or expired.  
Access: signed-in user.  
Parameters: `eid` (path, integer)  

**`GET /api/v1/patching/policy`** — The patch policy: `sla_critical_days` / `sla_important_days` (the days a critical / an important security update may stay pending before PATCH-OVERDUE is raised), `kev_as_critical` (an update against an actively exploited CVE gets the critical limit), `defer_days` (install only updates released at least that many days ago, unless approved; 0 = off), `timezone` (the zone a day is taken in for a manual start and for the end of an exception). `saved` is false while the defaults apply.  
Access: signed-in user.  

**`PUT /api/v1/patching/policy`** — Saves the patch policy (admin; audited with the old and the new values). The critical limit may not be longer than the important one. 422 for an unknown time zone.  
Access: signed-in user.  
Parameters: body: `sla_critical_days?`: integer; `sla_important_days?`: integer; `kev_as_critical?`: boolean; `defer_days?`: integer; `timezone?`: string  

**`GET /api/v1/patching/rings`** — Every enrolled machine with its patch ring (`test` | `pilot` | `production`; production unless set) and its HA set (machines with the same HA set name are patched one at a time, the next only after the one before is patched and connected again; when one fails the others are left alone). Plus counts per ring and the HA sets with their members.  
Access: signed-in user.  

**`PUT /api/v1/patching/rings`** — Sets the ring and / or the HA set of the named machines (admin; audited). Raises 422 when nothing is to change or the HA set name has other characters than letters, digits, space, dot, dash, underscore.  
Access: signed-in user.  
Parameters: body: `agents`: string[]; `ring?`: string — absent = leave the ring as it is; `ha_set?`: string — absent = leave as it is; an empty text removes the machine from its HA set  

**`GET /api/v1/patching/sla`** — Every machine with a patch inventory against the SLA. Per machine: the overdue security updates (the actively exploited first, then critical; each with its age, its limit and by how many days it is over), counts of critical / important / actively-exploited overdue ones, how many are within their limit and how many are excepted. `totals`: machines, compliant machines, percent, overdue counts. An update's age counts from its release date, or - when the package manager gives none - from the day it was first seen pending.  
Access: signed-in user.  

**`GET /api/v1/patching/updates`** — The pending updates across all machines, one row per KB / package: title, severity, on how many machines it is pending, its age in days (from the release date, else from when it was first seen), and its `state` under the deferral: `deferred` (younger than `defer_days`, with `days_left` and `release_on`), `approved` (by whom, when, note), `due` (old enough) - or `off` when no deferral is set. Newest first.  
Access: signed-in user.  

**`DELETE /api/v1/patching/updates/approve`** — Takes an approval back (admin; audited). The update is deferred again until it is old enough. Raises 404 when it was not approved.  
Access: signed-in user.  
Parameters: `item_id` (query, string, required)  

**`POST /api/v1/patching/updates/approve`** — Approves one update (KB / package) for installation before its deferral ends - on every machine and in every schedule (admin; audited). Approving again replaces the note.  
Access: signed-in user.  
Parameters: body: `item_id`: string; `note?`: string  

### Containers

**`GET /api/v1/containers`** — Containers the agents reported (Docker, Podman, containerd, CRI-O), newest inventory per agent: runtime, name, image and digest, state, restart count, privileged, ports, mounts (paths), Kubernetes cluster / namespace / pod / container / owner workload, last CPU %, memory and network rates. Filters: agent, runtime, state (`gone` = removed containers), image (substring), namespace, pod, k8s_cluster, q (name / image / id prefix / pod / namespace / agent), include_gone. Containers of agents outside the caller's organization / scope are never returned. `stale` marks containers whose agent has not sent an inventory for 20 minutes. Response: data.containers (list), data.summary (by state / runtime, privileged, restarting, stale hosts), data.options (values for the filter menus). The Kubernetes page links here with ?k8s_cluster=&namespace=&pod= (contract with the k8s area).  
Access: signed-in user.  
Parameters: `agent` (query, string); `runtime` (query, string); `state` (query, string) — running | exited | paused | created | gone ...; `image` (query, string); `namespace` (query, string); `pod` (query, string); `k8s_cluster` (query, string); `q` (query, string); `include_gone` (query, boolean, default False); `limit` (query, integer, default 2000)  

**`POST /api/v1/containers/agent/{agent_name}/refresh`** — Asks the agent for its container inventory now (`container_list`, agents 9.4+) instead of waiting for the next change, and stores it exactly like a reported inventory (new / gone containers, events, rules). Admin or analyst; audited (`containers.refresh`). `error` (HTTP 200) when the agent cannot answer.  
Access: signed-in user.  
Parameters: `agent_name` (path, string)  

**`GET /api/v1/containers/agent/{agent_name}/{cid}`** — One container (id or unique prefix) on one agent: the stored record and its host, lifecycle events (seen, started, stopped with exit code, restarted, OOM, privileged, gone, console actions), its CONTAINER-* alerts, the process starts / stops telemetry attributed to it in `hours`, and CPU / memory / network samples (at most 48 h). 404 when the agent never reported it; 403 for an agent outside the caller's scope.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `cid` (path, string); `hours` (query, integer, default 24)  

**`POST /api/v1/containers/agent/{agent_name}/{cid}/action`** — Runs a lifecycle action on the container through its runtime (`container_action`, agents 9.4+): Docker / Podman stop, start, restart, kill, pause, unpause; CRI (containerd / CRI-O) stop, kill (stop without grace) and remove - the kubelet starts a pod's containers again, so the answer carries that note. The agent refuses its own container. Admin or analyst with write on Containers; the console asks for confirmation first. Recorded as a container event and audited (`containers.action`) with the state before and after. 400 for an action the runtime does not offer.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `cid` (path, string); body: `action`: string — stop | start | restart | kill | pause | unpause (Docker / Podman); stop | kill | remove (CRI); `timeout?`: integer — grace period for stop / restart (seconds); `reason?`: string  

**`GET /api/v1/containers/agent/{agent_name}/{cid}/inspect`** — Live inspect from the agent (`container_inspect`, agents 9.4+): the current record plus user, working directory, entrypoint / command, restart policy, added / dropped capabilities, health, addresses and the NAMES of the environment variables (never their values). An agent that cannot answer gives `live_error` (HTTP 200).  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `cid` (path, string)  

**`POST /api/v1/containers/agent/{agent_name}/{cid}/kill-process`** — Terminates one process inside the container (`container_kill_process`, agents 9.4+): the agent first checks the host PID is in THAT container (/proc/<pid>/cgroup) and, with create_time, that it is still the same process, then uses the Response kill (SIGTERM, SIGKILL after 3 s; never the agent itself or a system-critical program - those come back under `refused`). Admin or analyst with write on Containers and on Response actions. Recorded in the response action history (kind kill, shown in Blocking / Response history) and audited (`containers.kill_process`).  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `cid` (path, string); body: `pid`: integer — host PID (from the Processes tab); `create_time?`: number — the process's create_time (refused when the PID was reused); `tree?`: boolean; `reason?`: string  

**`GET /api/v1/containers/agent/{agent_name}/{cid}/logs`** — The container's stdout / stderr from the runtime (`container_logs`, agents 9.4+): the last `tail` lines (at most 5000), optionally `since` and filtered by `q`; at most 512 KB per answer (`truncated`). ANSI colours and control characters are removed. format=text downloads the lines as a .log file. Every read is audited (`containers.logs`) because logs can contain personal or secret data. `live_error` (HTTP 200) when the agent cannot answer.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `cid` (path, string); `tail` (query, integer, default 200); `since` (query, string) — epoch seconds, ISO time, or 15m / 2h / 1d; `q` (query, string) — keep lines containing this (case-insensitive); `timestamps` (query, boolean, default True); `format` (query, string, default json)  

**`GET /api/v1/containers/agent/{agent_name}/{cid}/network`** — Listening sockets and connections of one container in `hours` (inbound / outbound, peer address and port, process, count, first / last seen) with each peer resolved to another container (any agent the caller sees), a host with an agent, or an outside address.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `cid` (path, string); `hours` (query, integer, default 24)  

**`GET /api/v1/containers/agent/{agent_name}/{cid}/processes`** — Processes running in the container right now (`container_processes`, agents 9.4+), with HOST PIDs and create_time (what Kill and Trace use), parent, user, command line, CPU %, memory, threads and the PID inside the container. Linux reads /proc/<pid>/cgroup; elsewhere the runtime's `top`. `live_error` (HTTP 200) when the agent cannot answer.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `cid` (path, string)  

**`GET /api/v1/containers/agent/{agent_name}/{cid}/stats`** — CPU (% of one core), memory in use and limit, network receive / transmit bytes per second and PIDs of one container over `hours`, averaged into 1 / 5 / 30 minute buckets.  
Access: signed-in user.  
Parameters: `agent_name` (path, string); `cid` (path, string); `hours` (query, integer, default 6)  

**`GET /api/v1/containers/flow-map`** — Who talked to whom in [at - window, at]: nodes are containers (or pods / workloads with group_by), hosts with an agent and outside addresses; edges carry connection counts, service ports and transport. Built from the network events agents attributed to containers (connections inside container network namespaces and host-network containers). A connection seen from both ends counts once. `at` follows the console clock (?at=).  
Access: signed-in user.  
Parameters: `agent` (query, string); `k8s_cluster` (query, string); `namespace` (query, string); `at` (query, string) — end of the window (ISO time); default now; `window` (query, integer, default 15) — minutes; `group_by` (query, string, default container)  

**`GET /api/v1/containers/hosts`** — Agents that report a container runtime (or run as a Kubernetes node agent): machine name, OS, online, the runtimes found (Docker / Podman / containerd / CRI-O with version and endpoint, or why one did not answer), the candidates that are absent and why, Kubernetes cluster / node (kubelet version, Ready), containers total / running, last inventory and stats times, `stale` after 20 minutes without an inventory. Limited to the caller's agents.  
Access: signed-in user.  

**`GET /api/v1/containers/k8s/clusters`** — Kubernetes clusters known to the Containers page: every cluster with a node-agent enrollment token (created by, when, rotated, revoked, enrollments used, nodes enrolled) and every cluster name node agents report, with their agents (online / last seen) and container counts. The token itself is never returned.  
Access: signed-in user.  

**`POST /api/v1/containers/k8s/clusters/{cluster}/revoke`** — Revokes the cluster's enrollment token (admin): no node can enroll with it any more (running agents keep their broker account until they are removed on the Agents page). Audited (`containers.k8s.revoke`).  
Access: signed-in user.  
Parameters: `cluster` (path, string)  

**`POST /api/v1/containers/k8s/clusters/{cluster}/rotate`** — Invalidates every enrollment token issued for the cluster (admin). Running agents keep their broker account; a node pod that restarts needs a new Secret - download the manifest again (it carries a new token) and `kubectl apply` it. No token is returned. Audited (`containers.k8s.rotate`).  
Access: signed-in user.  
Parameters: `cluster` (path, string)  

**`GET /api/v1/containers/k8s/daemonset.yaml`** — The Kubernetes manifest for the RADIS node agent (admin): Namespace guardlynx, ServiceAccount, a ClusterRole that may only get nodes and get / list pods, its binding, a Secret with this cluster's enrollment token and the server URL, and the DaemonSet (hostPID, hostNetwork, read-only mounts of /proc, /sys/fs/cgroup, /var/log/pods, /var/log/containers and the `runtime` socket - containerd, cri-o, k3s or docker -, capabilities SYS_PTRACE / DAC_READ_SEARCH / KILL or `privileged`, tolerations for every taint). v9.4.1: every call puts a NEW enrollment token in the manifest - it is not stored (sha256 only) and cannot be shown again; tokens issued earlier for the cluster keep working until Rotate / Revoke. `server` is the address nodes use to reach RADIS (same rules as the Installation page; default PUBLIC_BASE_URL or the browser's address). `image` defaults to CONTAINERS_NODE_AGENT_IMAGE, else a placeholder the comment tells you to replace. format=json returns {yaml, cluster, server_url, created, apply_command}. Audited (`containers.k8s.daemonset`); the token is never logged.  
Access: signed-in user.  
Parameters: `cluster` (query, string, required); `server` (query, string) — RADIS address the nodes reach (host, IP or URL); `image` (query, string) — the node-agent image you built and pushed; `runtime` (query, string, default containerd); `privileged` (query, boolean, default False); `group` (query, string); `format` (query, string, default yaml)  

**`POST /api/v1/containers/k8s/enroll`** — Called by the node-agent container at start (no login; rate-limited per IP) with the cluster's enrollment token, the cluster name and its node name (downward API). Creates or updates the agent `<cluster>-<nodeName>` in the token's organization and group, records the node on the token, provisions (or resets) the agent's broker account and returns the MQTT host / port / TLS / credentials and topics; format=env answers the agent's .env as text. 401 for a bad / revoked token or another cluster's token; 409 when that agent name belongs to a machine that is not a node of this cluster; 503 when the broker account cannot be created. Audited (`containers.k8s.enroll`).  
Access: signed-in user.  
Parameters: `format` (query, string, default json); body: `token`: string; `cluster`: string; `node`: string; `host_facts?`: object  

### Core

**`GET /api/health`** — Liveness + readiness. Returns 503 if the database is unreachable.  
Access: signed-in user.  

**`GET /api/v1/binaries/{name}`** — Agent binary download for new installs (setup.sh / windows_install.ps1): the release marked *current* for that OS under Agent updates when there is one, else the copy bundled in src/binaries. Registration no longer happens here — the installer enrolls with POST /api/v1/agent-enroll using a one-time token.  
Access: signed-in user.  
Parameters: `name` (path, string)  

**`GET /api/v1/nssm`** — Serves the bundled nssm-2.24.zip Windows service helper as a file download. Raises 404 if the archive is not present on disk.  
Access: signed-in user.  

**`GET /api/v1/scripts/{name}`** — Installer and uninstaller scripts (`setup.sh`, `windows_install.ps1`, `uninstall-linux.sh`, `uninstall-windows.ps1`) and the uninstall guide `UNINSTALL.md`. `https://YOUR_HOST` is replaced with the public base URL.  
Access: signed-in user.  
Parameters: `name` (path, string)  

**`GET /healthCheck`** — Liveness + readiness. Returns 503 if the database is unreachable.  
Access: signed-in user.  

