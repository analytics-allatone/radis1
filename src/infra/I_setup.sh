#!/usr/bin/env bash
# RADIS self-hosted bootstrap (v9.30.0): installs Docker, writes .env with fresh secrets and starts the stack.
#
#   sudo ./src/infra/I_setup.sh                       # auto-detect this server's public IP
#   sudo ./src/infra/I_setup.sh radis.example.com     # a DOMAIN name (best when the public IP changes)
#   sudo ./src/infra/I_setup.sh 137.23.38.11          # a fixed public IP
#   sudo ./src/infra/I_setup.sh radis.example.com --https    # the console is served over HTTPS (reverse proxy)
#
# The address is how AGENTS and the CONSOLE reach this server, not what the box binds (it always binds 0.0.0.0).
# For a server whose public IP is dynamic, give a DOMAIN name and keep its DNS pointed at the box (ddns-update.sh
# does that automatically). Then a new IP never breaks the agents, because they connect to the name.
#
# Options:
#   --domain NAME   treat the address as a domain (same as giving a domain as the argument)
#   --ip ADDR       treat the address as an IP
#   --https         PUBLIC_BASE_URL uses https:// with no :8000 (you run nginx + a certificate in front - README)
#   --port N        console / API port (default 8000; ignored with --https unless you also pass it)
#   --detect        force auto-detect of the public IP (the default when no address is given)
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/../.."

log()  { printf ">> %s\n" "$*"; }
warn() { printf "   !  %s\n" "$*"; }
die()  { printf "[ERROR] %s\n" "$*" >&2; exit 1; }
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
[[ ${EUID:-$(id -u)} -eq 0 || ${RADIS_ALLOW_NONROOT:-0} == 1 ]] || die "Run with sudo."

ADDR=""; KIND=""; SCHEME="http"; PORT="8000"; DETECT=0; SCHEME_SET=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain) ADDR="${2:-}"; KIND="domain"; shift 2;;
        --ip)     ADDR="${2:-}"; KIND="ip"; shift 2;;
        --https)  SCHEME="https"; SCHEME_SET=1; shift;;
        --http)   SCHEME="http"; SCHEME_SET=1; shift;;
        --port)   PORT="${2:-}"; shift 2;;
        --agent-store) AGENT_STORE_DIR="${2:-}"; shift 2;;   # v9.37.0: host folder for agent builds, e.g. /u01/agent
        --detect) DETECT=1; shift;;
        -h|--help) sed -n '2,25p' "$0"; exit 0;;
        --*) die "unknown option $1";;
        *) [[ -z "$ADDR" ]] && ADDR="$1" || die "unexpected argument $1"; shift;;
    esac
done
AGENT_STORE_DIR="${AGENT_STORE_DIR:-}"
[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "--port must be 1-65535"

# strip a scheme or :port a person may paste, keep the bare host
host_of() { printf '%s' "$1" | sed -E -e 's#^[a-zA-Z]+://##' -e 's#/.*$##' -e 's#^\[([^]]+)\]#\1#' -e 's#:[0-9]+$##'; }
is_ip() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || [[ "$1" == *:* ]]; }
valid_domain() { [[ "$1" =~ ^([A-Za-z0-9](-?[A-Za-z0-9])*\.)+[A-Za-z]{2,}$ ]]; }

detect_public_ip() {
    local ip
    for u in https://api.ipify.org https://ifconfig.me/ip https://checkip.amazonaws.com https://ipinfo.io/ip; do
        ip="$(curl -fsS --max-time 8 "$u" 2>/dev/null | tr -d '[:space:]')" || true
        if [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then printf '%s' "$ip"; return 0; fi
    done
    return 1
}

if [[ -z "$ADDR" || "$DETECT" -eq 1 ]]; then
    log "Detecting this server's public IP..."
    if ADDR="$(detect_public_ip)"; then
        KIND="ip"
        log "Public IP: $ADDR"
        warn "This is a fixed IP. If your public IP changes, agents pointed at it stop connecting."
        warn "For a dynamic IP, re-run with a domain name:  sudo $0 radis.example.com"
    else
        ADDR="$(hostname -I 2>/dev/null | awk '{print $1}')"; KIND="ip"
        [[ -n "$ADDR" ]] || die "could not work out an address - pass one: sudo $0 <domain-or-ip>"
        warn "Could not reach a public-IP service; using this host's own address $ADDR."
        warn "If that is a private IP, agents outside this network will not reach the server - pass the public address or a domain."
    fi
fi

ADDR="$(host_of "$ADDR")"
[[ -n "$ADDR" ]] || die "empty address"
if [[ -z "$KIND" ]]; then
    if is_ip "$ADDR"; then KIND="ip"; else KIND="domain"; fi
fi
if [[ "$KIND" == "domain" ]]; then
    valid_domain "$ADDR" || die "'$ADDR' is not a valid domain name"
else
    is_ip "$ADDR" || die "'$ADDR' is not a valid IP address"
fi

# v9.36.0: HTTPS via Caddy is the DEFAULT when a domain is given (an IP can't get a Let's Encrypt cert, so it
# stays HTTP). Pass --http to force plain HTTP on a domain.
if [[ "$SCHEME_SET" == "0" && "$KIND" == "domain" ]]; then SCHEME="https"; log "Domain '$ADDR' - enabling HTTPS with Caddy by default (use --http for plain HTTP on :$PORT)."; fi

if [[ "$SCHEME" == "https" ]]; then
    [[ "$KIND" == "domain" ]] || die "HTTPS needs a DOMAIN (Let's Encrypt cannot certify a bare IP). Give a domain, or pass --http."
    BASE="https://$ADDR"        # Caddy terminates TLS on 443 and proxies to the API
else
    BASE="http://$ADDR:$PORT"
fi

log "Server address: $ADDR ($KIND)   console: $BASE"

# 1. Docker
if ! (command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1); then
    log "Installing Docker..."
    curl -fsSL https://get.docker.com | sh
    systemctl enable --now docker
fi

# 2. .env with real secrets
if [[ ! -f .env ]]; then
    log "Generating .env from .env.example with fresh secrets"
    rand()   { python3 -c "import secrets; print(secrets.token_urlsafe($1))"; }
    fernet() { python3 -c "import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"; }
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
        -e "s|^DDNS_DOMAIN=.*|DDNS_DOMAIN=$([[ "$KIND" == domain ]] && echo "$ADDR")|" \
        .env.example > .env
    chmod 600 .env
    log ".env written (chmod 600). Review it before exposing the server."
else
    log ".env exists - leaving it untouched. To change the address later:  bash set-address.sh ${ADDR}"
fi

# v9.35.0: --https turns on the Caddy reverse proxy (profile "https"), persisted via COMPOSE_PROFILES in .env
# so every later `docker compose up` keeps it running.
if [[ "$SCHEME" == "https" ]]; then
    if grep -q '^COMPOSE_PROFILES=' .env 2>/dev/null; then sed -i 's|^COMPOSE_PROFILES=.*|COMPOSE_PROFILES=https|' .env
    else echo 'COMPOSE_PROFILES=https' >> .env; fi
    log "HTTPS on: Caddy will fetch a Let's Encrypt cert for ${ADDR} on 443 (open ports 80 and 443 to the internet)."
fi

# 3. up
mkdir -p license && chmod 777 license 2>/dev/null || true   # v9.32.0: writable license/machine/state dir
# v9.33.0 / v9.37.0: host folder for agent builds (uploads + history). Default ./agent-store, or --agent-store
# /u01/agent for a dedicated OS location (persisted as AGENT_STORE_DIR in .env, owned by container uid 10001).
if [[ -n "$AGENT_STORE_DIR" ]]; then
    log "Agent store: $AGENT_STORE_DIR"
    mkdir -p "$AGENT_STORE_DIR" || die "cannot create agent store $AGENT_STORE_DIR"
    chown -R 10001:10001 "$AGENT_STORE_DIR" 2>/dev/null || chmod -R 777 "$AGENT_STORE_DIR" 2>/dev/null || true
    if grep -q '^AGENT_STORE_DIR=' .env 2>/dev/null; then sed -i "s|^AGENT_STORE_DIR=.*|AGENT_STORE_DIR=${AGENT_STORE_DIR}|" .env
    else echo "AGENT_STORE_DIR=${AGENT_STORE_DIR}" >> .env; fi
else
    mkdir -p agent-store && chmod 777 agent-store 2>/dev/null || true
fi
# v9.35.9: if PostgreSQL + MQTT are already running (a re-run/update), rebuild and recreate ONLY the RADIS app
# container - the database and broker are left exactly as they are. A fresh box builds the whole stack.
API_SVC="sentinel-api"
running() { docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$1"; }
docker rm -f sentinel-mqtt-init >/dev/null 2>&1 || true   # stale one-shot init would block an up
if running sentinelpg && running sentinelmqtt; then
    log "PostgreSQL + MQTT already running - rebuilding ONLY the RADIS app container (DB/broker untouched)..."
    docker compose up -d --build --no-deps --force-recreate "$API_SVC"
    docker compose start sentinelpg sentinelmqtt >/dev/null 2>&1 || true   # ensure DB+broker are up (no recreate)
else
    log "Building and starting the stack (first build takes several minutes)..."
    docker compose up -d --build
fi
# v9.35.9: wait for the app to actually be healthy, and show final status
APP_CN="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -xE 'radis|sentinel' | head -1)"; [ -n "$APP_CN" ] || APP_CN=radis
log "Waiting for the RADIS app to become healthy..."
if wait_healthy "$APP_CN" 60; then log "RADIS app container '$APP_CN' is up and healthy."
else warn "the app did not report healthy in time - recent logs:"; docker logs --tail=30 "$APP_CN" 2>&1 | sed 's/^/     /'; fi
# v9.36.0: Caddy (HTTPS) - like the DB/broker: leave it if running, create it if HTTPS is on and it is not.
if [[ "$SCHEME" == "https" ]]; then
    if running radis-caddy; then log "Caddy (HTTPS) already running - left unchanged."
    else log "Starting Caddy (HTTPS on 443; Let's Encrypt for ${ADDR})..."; docker compose up -d --no-deps caddy || warn "Caddy did not start - check: docker logs radis-caddy"; fi
fi
docker compose ps
# v9.32.2: give the API container (uid 10001) write access to src/binaries so agent uploads work
# (Administration -> Agent updates); without it an upload fails with 507 "store not writable".
[ -f tools/fix-binaries-perms.sh ] && { bash tools/fix-binaries-perms.sh || true; }

echo
log "RADIS is up. Create the first super admin at:  ${BASE}/app/register"
echo "   Open the firewall for: TCP ${PORT} (console), 1883 (agents), 8883 (encrypted agents, after agent-tls.sh)."
if [[ "$KIND" == "domain" ]]; then
    echo "   DNS: point an A record for ${ADDR} at this server's public IP."
    echo "        If the public IP is dynamic, keep it current automatically:  bash ddns-update.sh install"
    echo "   Encrypted agents + a matching certificate:  bash agent-tls.sh enable ${ADDR}"
else
    echo "   Encrypted agents:  bash agent-tls.sh enable ${ADDR}"
    echo "   Tip: a dynamic public IP is far easier with a domain name - see README (Dynamic IP)."
fi
