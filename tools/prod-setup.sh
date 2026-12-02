#!/usr/bin/env bash
# v9.31.0 - bring RADIS up from a PRE-BUILT image (no source on this machine). Runs on the client, inside the
# unpacked runtime bundle, after the image was `docker load`ed. Writes .env with fresh secrets, opens the
# firewall and starts the stack (PostgreSQL + MQTT + RADIS) WITHOUT building anything.
#
#   bash tools/prod-setup.sh [domain-or-ip] [--https] [--port N]
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1   # the bundle root (one up from tools/)
log()  { printf ">> %s\n" "$*"; }
warn() { printf "   !  %s\n" "$*"; }
die()  { printf "\n[ERROR] %s\n" "$*" >&2; exit 1; }
# v9.35.9: wait until a container reports healthy (or just running, if it has no healthcheck)
wait_healthy() {
    local cn="$1" tries="${2:-60}" st
    for _ in $(seq 1 "$tries"); do
        st="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cn" 2>/dev/null || echo missing)"
        case "$st" in healthy|running) return 0;; exited|dead) return 1;; esac
        sleep 2
    done
    return 1
}
[ -f docker-compose.yml ] || die "run inside the RADIS runtime folder"
command -v docker >/dev/null 2>&1 || die "Docker is not installed"

ADDR=""; KIND=""; SCHEME="http"; PORT="8000"; SCHEME_SET=0
while [ $# -gt 0 ]; do
    case "$1" in
        --domain) ADDR="${2:-}"; KIND="domain"; shift 2;;
        --ip) ADDR="${2:-}"; KIND="ip"; shift 2;;
        --https) SCHEME="https"; SCHEME_SET=1; shift;;
        --http) SCHEME="http"; SCHEME_SET=1; shift;;
        --port) PORT="${2:-}"; shift 2;;
        --agent-store) AGENT_STORE_DIR="${2:-}"; shift 2;;   # v9.37.0: host folder for agent builds, e.g. /u01/agent
        --*) die "unknown option $1";;
        *) [ -z "$ADDR" ] && ADDR="$1" || die "unexpected argument $1"; shift;;
    esac
done
AGENT_STORE_DIR="${AGENT_STORE_DIR:-}"
host_of() { printf '%s' "$1" | sed -E -e 's#^[a-zA-Z]+://##' -e 's#/.*$##' -e 's#^\[([^]]+)\]#\1#' -e 's#:[0-9]+$##'; }
is_ip() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || [[ "$1" == *:* ]]; }
valid_domain() { [[ "$1" =~ ^([A-Za-z0-9](-?[A-Za-z0-9])*\.)+[A-Za-z]{2,}$ ]]; }
detect_public_ip() { local ip; for u in https://api.ipify.org https://ifconfig.me/ip https://checkip.amazonaws.com; do ip="$(curl -fsS --max-time 8 "$u" 2>/dev/null | tr -d '[:space:]')" || true; [[ "$ip" =~ ^[0-9.]+$ ]] && { printf '%s' "$ip"; return 0; }; done; return 1; }

if [ -z "$ADDR" ]; then
    log "Detecting this server's public IP..."
    ADDR="$(detect_public_ip)" && KIND="ip" || { ADDR="$(hostname -I 2>/dev/null | awk '{print $1}')"; KIND="ip"; warn "using $ADDR"; }
fi
ADDR="$(host_of "$ADDR")"; [ -n "$ADDR" ] || die "empty address"
[ -n "$KIND" ] || { is_ip "$ADDR" && KIND="ip" || KIND="domain"; }
[ "$KIND" = domain ] && { valid_domain "$ADDR" || die "'$ADDR' is not a valid domain"; } || { is_ip "$ADDR" || die "'$ADDR' is not a valid IP"; }
# v9.36.0: HTTPS via Caddy is the DEFAULT when a domain is given (Let's Encrypt can't certify a bare IP, so an IP
# stays HTTP). Pass --http to force plain HTTP on a domain, or --https is implied.
if [ "$SCHEME_SET" = 0 ] && [ "$KIND" = domain ]; then SCHEME="https"; log "Domain '$ADDR' - enabling HTTPS with Caddy by default (use --http to serve plain HTTP on :$PORT)."; fi
if [ "$SCHEME" = https ]; then [ "$KIND" = domain ] || die "HTTPS needs a DOMAIN (Let's Encrypt cannot certify a bare IP) - give a domain or pass --http"; BASE="https://$ADDR"; else BASE="http://$ADDR:$PORT"; fi

if [ ! -f .env ]; then
    log "Writing .env with fresh secrets (address: $ADDR)"
    rand()   { python3 -c "import secrets;print(secrets.token_urlsafe($1))" 2>/dev/null || head -c"$1" /dev/urandom | base64 | tr -d '/+=' | cut -c1-"$1"; }
    fernet() { python3 -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())" 2>/dev/null || head -c32 /dev/urandom | base64; }
    sed -e "s|^APP_ENV=.*|APP_ENV=production|" \
        -e "s|^JWT_SECRET_KEY=.*|JWT_SECRET_KEY=$(rand 48)|" \
        -e "s|^DB_PASSWORD=.*|DB_PASSWORD=$(rand 24)|" \
        -e "s|^MQTT_PASS=.*|MQTT_PASS=$(rand 24)|" \
        -e "s|^MQTT_ADMIN_PASS=.*|MQTT_ADMIN_PASS=$(rand 24)|" \
        -e "s|^CRED_ENC_KEY=.*|CRED_ENC_KEY=$(fernet)|" \
        -e "s|^MQTT_PUBLIC_HOST=.*|MQTT_PUBLIC_HOST=${ADDR}|" \
        -e "s|^PUBLIC_BASE_URL=.*|PUBLIC_BASE_URL=${BASE}|" \
        -e "s|^CORS_ORIGINS=.*|CORS_ORIGINS=${BASE}|" \
        -e "s|^SERVER_ADDRESS=.*|SERVER_ADDRESS=${ADDR}|" \
        -e "s|^SERVER_ADDRESS_KIND=.*|SERVER_ADDRESS_KIND=${KIND}|" \
        -e "s|^DDNS_DOMAIN=.*|DDNS_DOMAIN=$([ "$KIND" = domain ] && echo "$ADDR")|" \
        .env.example > .env
    chmod 600 .env
else
    warn ".env exists - leaving it untouched (change the address with: bash set-address.sh $ADDR)"
fi

mkdir -p src/infra/certs gateway/geoip vpn            # bind-mount targets compose expects to exist
mkdir -p license && chmod 777 license                 # v9.32.0: writable license/machine/state (container uid 10001)
# v9.33.0 / v9.37.0: host folder for agent builds (uploads + release history). Default ./agent-store, or a
# dedicated OS location via --agent-store /u01/agent (persisted as AGENT_STORE_DIR in .env, which docker-compose
# binds). Owned by the container user (uid 10001) so uploads are writable without touching src/binaries.
if [ -n "$AGENT_STORE_DIR" ]; then
    log "Agent store: $AGENT_STORE_DIR (uploaded agent builds saved + served from here)."
    mkdir -p "$AGENT_STORE_DIR" || die "cannot create agent store $AGENT_STORE_DIR"
    chown -R 10001:10001 "$AGENT_STORE_DIR" 2>/dev/null || chmod -R 777 "$AGENT_STORE_DIR" 2>/dev/null || true
    if grep -q '^AGENT_STORE_DIR=' .env 2>/dev/null; then sed -i "s|^AGENT_STORE_DIR=.*|AGENT_STORE_DIR=${AGENT_STORE_DIR}|" .env
    else echo "AGENT_STORE_DIR=${AGENT_STORE_DIR}" >> .env; fi
else
    mkdir -p agent-store && chmod 777 agent-store
fi
# v9.35.0: --https turns on the Caddy reverse proxy (profile "https"), persisted via COMPOSE_PROFILES in .env
if [ "$SCHEME" = https ]; then
    if grep -q '^COMPOSE_PROFILES=' .env 2>/dev/null; then sed -i 's|^COMPOSE_PROFILES=.*|COMPOSE_PROFILES=https|' .env
    else echo 'COMPOSE_PROFILES=https' >> .env; fi
    log "HTTPS on: Caddy fetches a Let's Encrypt cert for ${ADDR} on 443 (ports 80+443 must be open)."
fi
# v9.35.9 / v9.36.0: on a re-install/update, do NOT disturb a running PostgreSQL, MQTT or Caddy - only recreate
# the RADIS app container from the new image. A fresh box brings the whole stack up. Each supporting service
# (database, broker, HTTPS proxy) is "leave it if it is already running, create it if it is not"; the application
# is always updated. This also avoids the "container name sentinel-mqtt-init already in use" conflict.
API_SVC="sentinel-api"                                  # service name (stable); container is 'radis' (was 'sentinel')
running() { docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$1"; }
docker rm -f sentinel-mqtt-init >/dev/null 2>&1 || true   # stale one-shot init would block an up; safe to drop
if running sentinelpg && running sentinelmqtt; then
    log "PostgreSQL and MQTT are already running - updating ONLY the RADIS app container (database + broker left untouched)."
    docker compose up -d --no-deps --force-recreate "$API_SVC" || die "docker compose failed"
    docker compose start sentinelpg sentinelmqtt >/dev/null 2>&1 || true   # make sure DB+broker are up (no recreate, data kept)
else
    log "Starting the full stack (PostgreSQL + MQTT + RADIS) from the pre-built image..."
    docker compose up -d || die "docker compose failed"
fi

# v9.35.9: make sure everything is up, then wait for the app to actually be healthy before declaring success
APP_CN="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -xE 'radis|sentinel' | head -1)"; [ -n "$APP_CN" ] || APP_CN=radis
log "Waiting for the RADIS app to become healthy..."
if wait_healthy "$APP_CN" 60; then
    log "RADIS app container '$APP_CN' is up and healthy."
else
    warn "the RADIS app did not report healthy in time - most recent log lines:"
    docker logs --tail=30 "$APP_CN" 2>&1 | sed 's/^/     /'
    warn "the database and broker were left untouched; fix the app and re-run this command to retry just the app."
fi

# v9.36.0: Caddy (HTTPS reverse proxy on 443), started AFTER the app is healthy so its backend is ready. Treated
# like the DB/broker: if Caddy is already running, leave it untouched; if HTTPS is on and it is not running, create
# it. The app above is always (re)created regardless.
if [ "$SCHEME" = https ]; then
    if running radis-caddy; then
        log "Caddy (HTTPS) already running - left unchanged."
    else
        log "Starting Caddy (HTTPS on 443; Let's Encrypt certificate for ${ADDR})..."
        docker compose up -d --no-deps caddy || warn "Caddy did not start - check: docker logs radis-caddy"
        sleep 3; docker logs --tail=6 radis-caddy 2>&1 | sed 's/^/     caddy: /' || true
    fi
fi
echo; log "Stack status:"; docker compose ps || true
# v9.32.2: let the API container (uid 10001) write agent uploads to src/binaries (Administration -> Agent
# updates). Without this a Windows/Linux agent upload fails with 507 "store not writable".
if [ -f tools/fix-binaries-perms.sh ]; then bash tools/fix-binaries-perms.sh || true
else docker exec -u 0 radis sh -c 'chown -R 10001 /app/src/binaries 2>/dev/null; chmod -R u+rwX /app/src/binaries 2>/dev/null' || true; fi
# v9.32.1: prove the pre-built image carries no readable source
[ -f verify-no-source.sh ] && { echo; bash verify-no-source.sh || true; }

OPEN_PORTS="8000 1883 8883"; [ "$SCHEME" = https ] && OPEN_PORTS="$OPEN_PORTS 80 443"   # v9.35.0: Caddy needs 80+443
for p in $OPEN_PORTS; do
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then firewall-cmd --permanent --add-port="$p"/tcp >/dev/null && continue; fi
    if command -v ufw >/dev/null 2>&1 && ufw status >/dev/null 2>&1; then ufw allow "$p"/tcp >/dev/null && continue; fi
    command -v iptables >/dev/null 2>&1 && { iptables -C INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport "$p" -m conntrack --ctstate NEW -j ACCEPT; }
done
command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1 || true

echo
log "RADIS is up. Create the first super admin at:  ${BASE}/app/register"
[ "$KIND" = domain ] && echo "   Dynamic IP? keep DNS current:  sudo bash ddns-update.sh install" || echo "   Tip: use a domain for a changing IP:  bash set-address.sh <domain>"
echo "   Encrypted agents:  bash agent-tls.sh enable ${ADDR}"
exit 0
