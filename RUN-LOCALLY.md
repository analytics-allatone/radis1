# Running Sentinel on localhost (from the zip)

Two ways to run the server+frontend, then how to connect an agent.

---

## Option A — everything with Docker (easiest)

Needs: Docker Desktop (Windows/macOS) or docker + compose plugin (Linux).

```bash
unzip sentinel-agent-updated-v2.zip && cd sentinel-agent-main
cp .env.example .env          # defaults are fine for localhost
docker compose up -d --build  # builds frontend + API, starts TimescaleDB + Mosquitto
```

Open **http://localhost:8000/app/register** → create the first super admin → log in.
Check: `python smoke_test.py --email you@x.com --password 'YourPass'`

Stop: `docker compose down` (data survives in volumes). Logs: `docker compose logs -f sentinel-api`.

---

## Option B — bare uvicorn (what you're doing now)

Needs: Python 3.11+, Node 18/20, and a PostgreSQL you can reach
(TimescaleDB image is easiest even if the rest is bare):

```bash
docker run -d --name sentinelpg -p 5432:5432 \
  -e POSTGRES_USER=sentinel -e POSTGRES_PASSWORD=devpass -e POSTGRES_DB=sentinel \
  timescale/timescaledb:latest-pg16
# (optional, for agents) docker compose up -d sentinelmqtt mqtt-init
```

### 1. Build the frontend ONCE (the API serves the built files)

```bash
cd sentinel-agent-main/frontend
npm ci
npm run build                 # creates frontend/build — the UI at /app
```

You do NOT run `npm start` for normal use. `npm start` (port 3000, hot reload)
is only for editing frontend code; it proxies API calls to localhost:8000.

### 2. Configure + start the API

```bash
cd ../            # repo root
cp .env.example .env
# edit .env minimally:
#   DB_USER=sentinel  DB_PASSWORD=devpass  DB_ENDPOINT=localhost  DB_NAME=sentinel
#   CRED_ENC_KEY=<python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())">
pip install -r requirements.txt
cd src
cp ../.env .env               # settings read .env from the working dir
uvicorn main:app --host 0.0.0.0 --port 8000
```

Open **http://localhost:8000/app/register**. Healthy startup log shows
`[db] …`, `[syslog] listening udp/5514`, `[app] Sentinel started`.
Verify: `python smoke_test.py --email you@x.com --password '...' --create-admin`

> Dev notes: `APP_ENV=development` tolerates default secrets and seeds the
> SAMPLE dashboards. MQTT absent → `[ingest] broker error … Reconnecting`
> every 5 s is harmless; agents just can't report until a broker runs.

---

## Deploying an AGENT on a localhost test machine

The agent needs (a) the MQTT broker running (compose service `sentinelmqtt`,
or `docker compose up -d sentinelmqtt mqtt-init`), and (b) an enrollment
token from the console.

**The product way (Linux/Windows server):**
1. Console → **Installation** page → enter an agent name → copy the generated
   one-line command (it embeds a one-time token, valid 60 min).
2. Run it on the target machine as root/Administrator. It downloads the
   binary, enrolls (gets its own MQTT username/password), writes `.env`,
   and installs a service (systemd / NSSM).

**Developer way — run the agent from source on the same laptop:**
```bash
cd sentinel-agent-main/agent
pip install -r requirements.txt       # psutil, watchdog, aiomqtt, …
cat > .env <<'EOF'
AGENT_NAME=my-laptop
SERVER_IP=localhost          # the MQTT broker host
MQTT_PORT=1883
# no MQTT_USER/PASS → legacy shared account (dev only); or enroll:
#   curl -X POST localhost:8000/api/v1/agent-enroll \
#     -H 'Content-Type: application/json' \
#     -d '{"token":"<from install command>","agent_name":"my-laptop"}'
#   and put the returned mqtt_user/mqtt_pass here.
EOF
python main.py               # Linux/macOS may need sudo for auth/file collectors
```
Within ~30 s the agent shows **active** on the Agents page and events start
flowing into Events / Overview / SOC Center.

---

## Windows agent — download, install, share

**Normal flow (server does the distribution):**
1. Console → **Installation** → OS: *Windows* → enter an agent name (+ optional
   group) → copy the generated PowerShell one-liner. It embeds your server URL
   and a **one-time enrollment token** (valid 60 min, single use).
2. On the Windows machine: open **PowerShell as Administrator**, paste, Enter.
   The script downloads `window_agent.exe` from your server, enrolls (receives
   its own MQTT username/password), writes `C:\sentinel-agent\.env`, installs
   NSSM and registers the **sentinel-agent** Windows service, then starts it.
3. Verify: the agent turns **active** on the Agents page within ~30 s.
   On the machine: `Get-Service sentinel-agent`,
   logs at `C:\sentinel-agent\logs\agent.log` / `agent.err`.

Uninstall: `Stop-Service sentinel-agent; sc.exe delete sentinel-agent;
Remove-Item -Recurse C:\sentinel-agent`.

**Reachability — the two things that break Windows installs:**
- The server URL in the command must be reachable *from that machine*
  (set `PUBLIC_BASE_URL=http://<server-ip>:8000` in `.env`, not localhost).
- Enrollment tells the agent which broker to use. Inside docker the broker
  is `sentinelmqtt` — meaningless outside. Set `MQTT_PUBLIC_HOST=<server-ip>`
  (and open 1883, or 8883 for TLS) in `.env` before generating the command.

**Sharing the agent without the script** (e.g. e-mailing it to a site admin):
- The exe itself is always downloadable at
  `http://<server>:8000/api/v1/binaries/window_agent.exe`
  (`linux_agent` for Linux). Send that file plus a `.env` containing
  `AGENT_NAME`, `SERVER_IP` (broker host), `MQTT_PORT`, `MQTT_USER`,
  `MQTT_PASS` from a `POST /api/v1/agent-enroll` call, and run the exe —
  as a service via NSSM or directly for a quick test.

**Rebuilding the binaries:** the shipped `src/binaries/window_agent.exe` /
`linux_agent` predate per-agent MQTT credentials — against the secured broker
they cannot authenticate. Rebuild from `agent/`, on each target OS:

```powershell
# on any Windows machine (needs Python 3.11+)
cd sentinel-agent-main\agent
pip install -r requirements.txt
pyinstaller --onefile --clean --name window_agent `
  --collect-submodules collectors `
  --collect-all cryptography --collect-all certifi --collect-all oracledb `
  --hidden-import pywintypes --hidden-import win32timezone `
  main.py
# → dist\window_agent.exe  → copy to the server at src\binaries\window_agent.exe
```
```bash
# on any x86_64 Linux (no root, no Docker): builds against glibc 2.17, so the
# binary runs on RHEL/CentOS/Oracle Linux 7-9, Ubuntu 18.04+, Debian 10+ ...
bash agent/build-linux.sh --publish
# → agent/dist/linux_agent, also copied to src/binaries/linux_agent
```
A plain `pyinstaller` build on a new distro fails on older servers with
`libm.so.6: version 'GLIBC_2.29' not found` — `build-linux.sh` avoids that and
checks every bundled library before it publishes.
`--collect-submodules collectors` is required: the database / web-server /
app-server probes are loaded by name at runtime, and without it the exe builds
fine but silently skips them.

**Agent shows offline / dashboard "+" or pause says "Agent did not respond"**
(fixed in v8.6): agents need their own broker role. The API creates it at
enrollment and, on every start, migrates agents enrolled by older versions —
`docker logs sentinel` shows `[dynsec] gave N existing agent(s) their own broker
role`. The agent reconnects by itself within seconds; no reinstall. On the
agent, `C:\sentinel-agent\logs\agent.log` must show
`[MQTT] listening for commands on server/command/<name>`; a line
`broker refused the command subscription` means AGENT_NAME ≠ MQTT_USER in
`C:\sentinel-agent\.env` — reinstall it with a fresh install command.
Restart/redeploy the server after replacing the binaries — every future
install command then serves the new build. (Dev shortcut with no rebuild:
run `python main.py` from `agent/` as in the section above.)

## Quick feature smoke on localhost
- Syslog: `echo '<164>%ASA-4-106023: Deny tcp src outside:1.2.3.4/55 dst inside:10.0.0.5/22 by access-group "T"' | nc -u -w1 localhost 5514` → appears in Firewall Logs.
- Or use **Firewall Logs → Add firewall** then the built-in test injector (`POST /api/v1/syslog/test`).
- `python smoke_test.py …` runs all 19 checks any time.

## New in v8

* **WAF click-through** — every bar and row on *Protection → WAF* opens a full-screen
  drill-down: attack category, source country, protected site, request path or source IP.
  It shows events/blocked/unique IPs, first/last seen, an hourly timeline, the top IPs,
  paths, countries, categories, sites and user agents behind the item, the matching events,
  and the **containment state per site**. One click blocks on one site or on every site:
  IP → blocklist + IP-ACL deny · country → geo block list · path → custom block rule ·
  category → managed rule set to *block*. Each is reversible (Release / Unblock).
  Attack-log rows open an **event panel** with the full request, the rule that fired,
  the source's 30-day history and the same block options.
  API: `GET /waf/drilldown?dim=kind|country|site|path|ip&value=…`,
  `GET /waf/events/{id}`, `POST /waf/block`, `POST /waf/unblock`
  (`{target, value, site_id|null, reason}`; admin/analyst).
* **Real-time detection engine** (`src/detections/`): stateful rules evaluated on every
  ingest batch plus a periodic sweep — brute force (and brute force followed by success),
  phishing lure domains, Office-spawns-shell, CPU/memory spike & drop vs a per-agent
  baseline, disk full. Alerts dedupe per rule/agent/entity and notify via
  `ALERT_EMAIL_TO` / `ALERT_SLACK_WEBHOOK` / `ALERT_TEAMS_WEBHOOK` / `ALERT_TELEGRAM`
  when severity ≥ `ALERT_NOTIFY_MIN_SEVERITY`. Tune at `GET/PATCH /detections/rules`,
  watch `GET /detections/status`, and fire a live test with
  `POST /detections/test {"scenario": "brute_force"|"brute_force_success"|"phishing_domain"|"office_spawn"|"cpu_spike"|"cpu_drop"|"disk_full"}`.
* **DB user self-heal (v8.5)** — `sentinelpg` now also *creates* `DB_USER` when the existing
  volume was made for a different user (and the database `DB_NAME` if missing), so changing
  `DB_USER`/`DB_PASSWORD`/`DB_NAME` in `.env` never locks the API out. Note: deleting Docker
  *images* never deletes the database — it lives in the volume `sentinel-agent-main_postgres-data`;
  only `docker compose down -v` (or `docker volume rm`) removes it.
* **Certificate upload (v8.4)** — WAF → Certificates → *Upload certificate*: Certificate + Private key + CA bundle
  (PEM, DER .cer, .p7b, encrypted keys) or a PFX/P12 with password; *Check* validates before saving. See WAF-GATEWAY.md.
* **WAF gateway (v8.3)** — the WAF now enforces on live traffic. A gateway (nginx + ModSecurity +
  OWASP CRS, `gateway/`) pulls policy, routing and certificates from RADIS every ~10 s, validates
  with `nginx -t` (rolls back on failure) and ships detections into the attack log. New WAF tabs:
  **Certificates** (Let's Encrypt HTTP-01/DNS-01, any ACME CA, upload, self-signed; auto-renew,
  expiry alerts), **Gateways** (register, token, status, generated config) and a **Routing** editor
  per site (pools of IP/domain backends over http/https, ordered rules, canary, redirects,
  maintenance, request simulator). Pilot: register a gateway, set `WAF_GATEWAY_TOKEN` in `.env`,
  `docker compose --profile waf up -d --build`. Production: `gateway/setup-waf.sh` on a DMZ server.
  Full guide: **WAF-GATEWAY.md**.
* **Endpoint pivot (v8.2)**: every WAF drill-down (category, country, site, path, IP) now has an
  *Endpoint activity* card — the processes on your agents that exchanged traffic with the attacker IPs
  in that slice (agent, pid, user, command line, sha256, attacker IPs with drill/block chips) and the
  files changed on those servers within 2 min of such a connection. Requests the WAF blocked never
  reach the origin, so enforcing sites correctly show none. API: `endpoint` in `GET /waf/drilldown`.
  The UI bundle for this build is `main.6e0742db.js` (check: `curl -s http://127.0.0.1:8000/app/waf | grep -o 'main\.[a-f0-9]*\.js'`).
* **Self-healing credentials (v8.1)**: `.env` is now the single source of truth on every
  `docker compose up`. `mqtt-init` (`src/infra/mosquitto/dynsec-init.sh`) logs in to the stored
  broker admin with `MQTT_ADMIN_*`; if refused (volume made with other credentials) it backs the
  old dynsec file up and re-creates it — no more "sentinelmqtt is unhealthy". `sentinelpg`
  (`src/infra/postgres/pg-entrypoint.sh`) re-applies `DB_PASSWORD` to the role after every start —
  no more "password authentication failed". Agents enrolled before an MQTT reset must re-enroll.
* **Deployment**: `bash fix-deploy.sh` does a clean, one-shot Docker deployment (fresh `.env`,
  reset volumes, build, wait for health). Postgres is published on `127.0.0.1:${PG_HOST_PORT:-5433}`
  so it never collides with a Postgres already installed on the host.

## New in v5
- **Agents → click any agent card** → full-screen view with its **attached
  components** (PostgreSQL / MySQL / Oracle / Redis / MongoDB / WildFly /
  JBoss / nginx / Apache) as health widgets — served from stored telemetry,
  so it works even while the agent is offline.
  API: `GET /api/v1/agent-components?agent_name=…`
- **WAF menu** (`/app/waf`) — Imperva-style: onboard a site (installs the
  managed baseline: SQLi/XSS/RCE/LFI/protocol/bot/scanner), per-rule action
  block / alert / challenge / off, rate limits, geo blocks, IP ACLs, custom
  rules, enforcing vs monitor mode, attack analytics + log.
- **AI & Data Flows menu** (`/app/flows`) — Aurva-style runtime observation:
  agent network events are classified against a 21-provider AI catalog
  (OpenAI, Anthropic, Gemini, Azure OpenAI, Bedrock, Ollama, …). Shadow
  routes raise SOC alerts (rule `AI-SHADOW-ROUTE`, severity 4); sanction a
  provider or set its policy from the page. "Re-scan traffic" re-classifies
  stored events after catalog edits.
- `python smoke_test.py` now runs 25 checks (WAF, AI flows, components).
- Upgrading an existing DB: `alembic upgrade head` (new revision 0002) or, in
  dev, just restart with `AUTO_CREATE_TABLES=true`.
