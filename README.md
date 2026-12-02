# Sentinel

Endpoint security + compliance platform: a lightweight agent for Linux/Windows/macOS
servers and workstations, a FastAPI backend with Sigma/ML/UEBA detection, and a
React console with SOC2 and regulatory-compliance (RBI / DPDP / customer policy)
reporting.

```
agent/      the endpoint agent (compiled to src/binaries/linux_agent, window_agent.exe)
src/        FastAPI API, MQTT ingest, detection engines, compliance module
frontend/   React console (CRA) — served by the API container at /app
alembic/    schema migrations
```

## Quick start (self-hosted)

```bash
cp .env.example .env            # edit the secrets — or let I_setup.sh generate them
sudo ./src/infra/I_setup.sh <public-ip-or-hostname>
# → http://<host>:8000/app/register   create the first super admin
```

`I_setup.sh` installs Docker, writes a `.env` with random secrets, and runs
`docker compose up -d --build`. The stack is:

| service       | image                              | notes                                   |
|---------------|------------------------------------|-----------------------------------------|
| `sentinelpg`  | timescale/timescaledb (pg16)       | hypertables + retention on event tables |
| `sentinelmqtt`| eclipse-mosquitto:2                | dynamic-security plugin, per-agent ACLs |
| `sentinel-api`| built from `Dockerfile`            | API + console on :8000                  |

## On-premises or SaaS (v9.17.0)

A new installation is **on-premises**: one company, one database. To run it as **SaaS with many customer
accounts** (public sign-up, 30-day trial, one RADIS with its own database per customer):

```bash
# bash, on the RADIS server (Linux), in this folder
bash saas-mode.sh enable http://YOUR-ADDRESS:8000 20     # 20 = customer RADIS at the same time
bash saas-mode.sh status
bash saas-mode.sh disable                                # back to on-premises; deletes nothing
```

See `UPGRADE-v9.17.0.md` for what it does, the firewall ports, and what is not in it yet (payments).

## Configuration

Everything is read from the environment by `src/core/settings.py`
(`.env.example` documents every key). The important ones:

| key | purpose |
|-----|---------|
| `APP_ENV` | `production` refuses to start with default secrets or `CORS_ORIGINS=*` |
| `JWT_SECRET_KEY`, `CRED_ENC_KEY` | token signing; Fernet key for stored service credentials |
| `DB_*` / `DATABASE_URL` | TimescaleDB connection |
| `MQTT_HOST/PORT/USER/PASS`, `MQTT_TLS`, `MQTT_CA_FILE` | broker connection for the API |
| `MQTT_PUBLIC_HOST/PORT` | what installers tell agents to connect to |
| `MQTT_ADMIN_USER/PASS` | Mosquitto dynsec admin — the API provisions agent accounts with it |
| `PUBLIC_BASE_URL` | public URL of this API, used in install commands |
| `AUTO_CREATE_TABLES` | `true` in dev; `false` in prod + `alembic upgrade head` |
| `EVENT_RETENTION_DAYS`, `METRICS_RETENTION_DAYS` | Timescale retention policies |
| `COMPLIANCE_DEMO_SEED` | load labelled SAMPLE compliance data when tables are empty (default: on outside production) |

## Agent enrollment (how an agent gets on the broker)

1. Admin opens **Installation**, enters a name → the API mints a **one-time
   enrollment token** (`agent_enrollments`, SHA-256 stored, 60 min TTL) and
   returns a copy-paste command.
2. The installer (`setup.sh` / `windows_install.ps1`) calls
   `POST /api/v1/agent-enroll` with the token. The API burns the token, creates
   the agent row, and provisions a **per-agent Mosquitto account** via the
   dynamic-security plugin (role `sentinel-agent`, ACLs scoped with `%u`):
   - publish `agent/events/<agent>`, `agent/response/<agent>`
   - subscribe `server/command/<agent>`
3. The installer writes `AGENT_NAME`, `SERVER_IP`, `MQTT_PORT`, `MQTT_USER`,
   `MQTT_PASS`, `MQTT_TLS` to the agent's `.env` and starts the service.

Agents connect with QoS 1 and a persistent session, buffer to disk while the
broker is unreachable, and replay on reconnect.

### One-command install, compiled image (v9.31.0)

Ship RADIS as a **pre-built, compiled image** so a client machine runs it with no source present and no manual
setup. On your build machine (has Docker), once per release:

```bash
tools/make-release.sh 9.31.0 https://downloads.yourco.com/radis
# upload dist/radis-api-9.31.0.tar.gz, dist/radis-runtime-9.31.0.tar.gz, dist/install.sh to that URL
```

Then on ANY client machine, one command does everything (installs Docker, downloads the image + runtime, starts
PostgreSQL + MQTT + RADIS, opens the firewall):

```bash
curl -fsSL https://downloads.yourco.com/radis/install.sh | sudo bash -s -- radis.client.com
```

The server inside the image is compiled to native `.so` (`Dockerfile.compiled` / `tools/build-compiled.sh`), so
`docker exec ... cat` shows no readable Python. This protects the source from theft; it does not stop someone
with **root on that host** from running or observing the service or reading `.env` secrets.

Prefer to build on the box itself from the full package? `sudo bash install.sh <domain-or-ip>` builds and starts
everything in one command from the unpacked folder.

### Server address and a dynamic public IP (v9.30.0)

Give the server a **domain name** instead of an IP when the public IP can change. Agents and the console are
told the name, nothing is pinned to the IP, so a new IP never breaks them as long as DNS points at the box.

```bash
sudo ./src/infra/I_setup.sh radis.example.com          # install against a domain
bash set-address.sh radis.example.com                  # or switch an existing install to a domain
bash set-address.sh --show                             # what agents and the console currently use
```

Keep the domain's DNS pointed at the current public IP automatically:

```bash
# set DDNS_DOMAIN, DDNS_PROVIDER (generic|cloudflare) and the provider's details in .env, then:
sudo bash ddns-update.sh install                       # updates DNS now and every 5 minutes
bash ddns-update.sh status
```

Installing with no address auto-detects the current public IP. A fixed IP still works; the installer warns that
a changing IP will break agents pointed at it.

### Encrypted agent connections (v9.26.0)

```bash
bash agent-tls.sh enable 192.168.1.50 radis.example.com   # every name / IP agents use to reach this server
bash agent-tls.sh status
```

Creates a private CA and the broker's certificate, switches the TLS listener on (port 8883) and sets
`AGENT_MQTT_TLS=true`. New agents connect encrypted and receive the CA certificate at enrolment. Agents installed
before are moved in the console (Administration → Agent updates → Agent connections); each one tests the
encrypted connection first and keeps the old one if the test fails. When every agent is encrypted,
`bash agent-tls.sh close-plain` makes port 1883 answer on the server itself only. See `UPGRADE-v9.26.0.md`.

### Sites without internet

Run the whole stack on-site (above), or put a Mosquitto **edge relay** on the LAN
that bridges to the central broker and queues to disk while the uplink is down —
see `src/infra/mosquitto/edge-bridge.conf.example`. Agents never notice outages.

### Agent CPU usage (performance profile)

`AGENT_PERF_PROFILE=balanced|low|max-visibility` in the agent's `.env`
(`C:\sentinel-agent\.env`, `/etc/sentinel-agent/.env`) sets every collector's
interval; `balanced` is the default and keeps the earlier intervals. Single keys
(`PROCESS_POLL_SECONDS`, `NETWORK_POLL_SECONDS`, `FILE_DEBOUNCE_SECONDS`,
`FILE_HASH_MAX_MB`, `FILE_IGNORE_DIRS`, …) override one value and are clamped to
safe bounds. The agent prints the active values at start; the full table is in
`agent/config/perf.py` and `WINDOWS.md` §3.5.

## Security model (summary)

- Every `/api/v1/*` route requires a bearer token except login/signup/refresh
  and the token-gated enrollment endpoint. Roles: `super_admin`, `admin`,
  `analyst`, `view_only`.
- Access tokens 60 min, refresh tokens 7 days (typed, cannot be swapped).
- Login is rate-limited per IP and per account; password policy enforced;
  TOTP 2FA; disabled accounts are rejected at login and refresh.
- `audit_logs` records every login attempt, user/agent/channel/schedule change
  and compliance acknowledgement with actor, IP and user-agent.
- Security headers on every response; CORS restricted to `CORS_ORIGINS`.
- Secrets are never in source. CI deploys with the server's own `.env`.

## Console

- **Overview** (`/app/overview`) — a widget board the user arranges: KPI tiles, live
  connection map, event timelines, alert feeds, capacity heat, onboarding checklist and
  more. Drag/resize in "Customise" mode; **zero-gravity placement** (widgets stay exactly
  where dropped — toggle gravity to auto-compact). Layouts persist per user
  (`/api/v1/me/dashboard`, `user_dashboards`), with a local copy as fallback.
- **Themes** — Light, Dark and **Zero Gravity** (space background, glass surfaces, glow),
  switchable from the top bar or Settings; `data-theme="zg"` tokens live in `phi.css`.
- **XDR Map** (`/app/xdr`) — endpoint + firewall connections merged, geolocated and drawn
  as animated arcs on a bundled world map (works air-gapped), with top-country table and a
  **CIDR subnet flow** Sankey + table (`/api/v1/xdr/connections`, `/api/v1/xdr/flows`).
  IP→location uses a local GeoLite2 database when `GEOIP_DB_PATH` is set, else a capped,
  cached public API.
- **Firewall Logs** (`/app/syslog`) — register Cisco ASA/FTD, Palo Alto, FortiGate,
  Check Point, SonicWall or generic devices; each vendor gets copy-paste configuration
  pointing at the built-in **syslog listener** (UDP/TCP, RFC3164/5424, octet-framing).
  Vendor parsers normalise into `firewall_events`; unknown senders are auto-registered as
  *pending* for approval. Dashboard: allowed/denied/threat timeline, top blocked
  sources/ports/rules/apps, device health, event search, test-line injector.
- **Network Devices** (`/app/network`) — router/switch monitoring over SNMP v2c/v3
  (CPU, memory, uptime, per-interface bps/error rates) with per-device dashboards, plus
  SSH **configuration backup** on a schedule: snapshots stored only on change, with
  unified **config diffs** in the UI (`pysnmp` + `asyncssh`; credentials Fernet-encrypted).
- **Settings / Activity log / Groups / Policies** — profile + password + 2FA + theme,
  the audit trail with filters, agents by enrollment group, and the policy view
  (routing rules, rule sources, schedules).

## Compliance dashboard

`/app/compliance` (API under `/api/v1/compliance/*`): overview KPIs, asset
inventory and coverage, OS and DB **N-1** patch posture (EoS, exceptions, SLA
breaches), regulatory sources (RBI Master Directions / CSF / IT Outsourcing,
DPDP, uploaded customer PDFs) with last-sync state, control detail
(requirement → origin clause → evidence facts → verdict), deviation diff
(NEW / CLOSED / REOPENED vs. previous run) with routing rules, pipeline data
flow, and scheduled reports. Tables live in `src/models/compliance_model.py`;
SAMPLE data in `src/compliance/seed.py`.

## Development

```bash
# API
cd src && cp ../.env.example .env && uvicorn main:app --reload
# console
cd frontend && npm ci && npm start          # proxies /api to :8000
# migrations
alembic revision --autogenerate -m "..." && alembic upgrade head
# standalone detection jobs (need requirements-detection.txt)
python src/rule_based/run_detection.py --lookback "24 hours"
```

CI (`.github/workflows/deploy.yml`) import-checks the API, runs the frontend
tests and build, and on `development` deploys with `docker compose` on the
target VM.
