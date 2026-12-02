#!/usr/bin/env bash
# One-shot clean deployment of Sentinel/GuardLynx with Docker.
# Run from the project folder (the one holding docker-compose.yml), in Git Bash:
#     bash fix-deploy.sh
# What it does, in order:
#   1. stops this stack (keeps nothing that can clash)
#   2. writes a complete, valid .env with fresh secrets
#   3. makes sure frontend/build and src/binaries exist
#   4. starts the stack from a clean database + broker volume
#   5. waits for the API, then prints what to open and how to log in
set -euo pipefail
cd "$(dirname "$0")"

say() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }

[ -f docker-compose.yml ] || { echo "run this inside the project folder (docker-compose.yml not found)"; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker Desktop is not running — start it and re-run."; exit 1; }

say "1/5  stopping any previous Sentinel stack (volumes are reset for a clean start)"
# compose refuses to interpolate without the required variables, so supply
# throw-away values: this must succeed even when no .env exists yet.
DB_PASSWORD=x MQTT_ADMIN_PASS=x docker compose down -v --remove-orphans
# belt and braces: remove the project's named volumes even if compose left any
docker volume ls -q | grep -E '^sentinel-agent-main_(postgres-data|mosquitto-(config|data|log))$' | xargs -r docker volume rm >/dev/null 2>&1 || true

say "2/5  writing .env"
gen() { python -c "import secrets; print(secrets.token_urlsafe($1))" 2>/dev/null \
     || python3 -c "import secrets; print(secrets.token_urlsafe($1))" 2>/dev/null \
     || docker run --rm python:3.12-slim python -c "import secrets; print(secrets.token_urlsafe($1))"; }
fernet() { python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" 2>/dev/null \
        || docker run --rm python:3.12-slim sh -c "pip -q install cryptography >/dev/null 2>&1; python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'"; }
if [ -f .env ]; then cp .env ".env.bak.$(date +%Y%m%d%H%M%S)"; fi
JWT=$(gen 48); MQ=$(gen 18); MQA=$(gen 18); FK=$(fernet)
cat > .env <<ENV
APP_ENV=development
APP_NAME=Sentinel
DEBUG=false
PUBLIC_BASE_URL=http://127.0.0.1:8000
CORS_ORIGINS=http://localhost:3000,http://localhost:8000,http://127.0.0.1:8000

JWT_SECRET_KEY=${JWT}
JWT_ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=60
REFRESH_TOKEN_EXPIRE_MINUTES=10080
PASSWORD_MIN_LENGTH=10
LOGIN_RATE_LIMIT_ATTEMPTS=8
LOGIN_RATE_LIMIT_WINDOW_SECONDS=300
CRED_ENC_KEY=${FK}

DB_USER=sentinel
DB_PASSWORD=password
DB_ENDPOINT=sentinelpg
DB_PORT=5432
DB_NAME=sentinel
# host port the database is published on (loopback only) — 5433 avoids any local Postgres
PG_HOST_PORT=5433
DB_POOL_SIZE=10
DB_MAX_OVERFLOW=20
AUTO_CREATE_TABLES=true
TIMESCALE_ENABLED=true
TIMESCALE_CHUNK_INTERVAL=1 day
EVENT_RETENTION_DAYS=90
METRICS_RETENTION_DAYS=30

MQTT_HOST=sentinelmqtt
MQTT_PORT=1883
MQTT_USER=sentinel-server
MQTT_PASS=${MQ}
MQTT_TLS=false
MQTT_CA_FILE=
MQTT_TLS_INSECURE=false
MQTT_PUBLIC_HOST=127.0.0.1
MQTT_PUBLIC_PORT=1883
MQTT_DYNSEC_ENABLED=true
MQTT_ADMIN_USER=sentinel-admin
MQTT_ADMIN_PASS=${MQA}
ENROLL_TOKEN_TTL_MINUTES=60

SYSLOG_ENABLED=true
SYSLOG_BIND=0.0.0.0
SYSLOG_UDP_PORT=5514
SYSLOG_TCP_PORT=5514
SYSLOG_REQUIRE_REGISTERED=false

HQ_LAT=28.6139
HQ_LNG=77.2090
HQ_LABEL=HQ
GEOIP_DB_PATH=

NETMON_ENABLED=true
NETMON_POLL_SECONDS=60
NETMON_CONFIG_BACKUP_HOURS=24

INGEST_BATCH_SIZE=50
INGEST_FLUSH_SECONDS=2
AGENT_STATUS_POLL_SECONDS=30
AGENT_COMMAND_TIMEOUT=30
COMPLIANCE_DEMO_SEED=false

DETECTIONS_ENABLED=true
DETECTIONS_SWEEP_SECONDS=60
ALERT_NOTIFY_MIN_SEVERITY=4
ALERT_EMAIL_TO=
ALERT_SLACK_WEBHOOK=
ALERT_TEAMS_WEBHOOK=
ALERT_TELEGRAM=

GMAIL_USER=
GMAIL_APP_PASSWORD=
GMAIL_FROM=
OUTLOOK_USER=
OUTLOOK_PASSWORD=
OUTLOOK_FROM=
TWILIO_ACCOUNT_SID=
TWILIO_AUTH_TOKEN=
TWILIO_WHATSAPP_FROM=
FAST2SMS_API_KEY=
MS_TEAMS_CLIENT_ID=
MS_TEAMS_TENANT_ID=
MS_TEAMS_REFRESH_TOKEN=
ENV
echo ".env written (previous copy kept as .env.bak.*)"

say "3/5  checking files the image needs"
[ -f frontend/build/index.html ] || { echo "frontend/build is missing — use the release zip (it ships the built UI)"; exit 1; }
mkdir -p src/binaries/releases
bash tools/fix-binaries-perms.sh || true   # v9.3.1: the API container writes uploaded agent builds here
grep -q '^frontend/build' .dockerignore 2>/dev/null && sed -i '/^frontend\/build/d' .dockerignore || true

say "4/5  building image and starting containers"
docker compose up -d --build

say "5/5  waiting for the API"
for i in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1; then
    echo; curl -s http://127.0.0.1:8000/api/health; echo
    docker compose ps
    cat <<DONE

  Ready.  Open  http://127.0.0.1:8000/app/register  and create the first account
  (it becomes super_admin), then log in at http://127.0.0.1:8000/app
  (Previous data was reset on purpose so passwords and secrets all match.)

  Then verify:   python smoke_test.py --email YOU --password 'YOURPASS' --syslog-port 514
DONE
    exit 0
  fi
  sleep 3
done
echo "API did not come up in 3 minutes — recent log:"; docker compose logs --tail=40 sentinel-api
exit 1
