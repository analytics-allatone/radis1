#!/usr/bin/env bash
# RADIS 9.30.0 - change the address agents and the console use to reach this server, after installation.
#
#   bash set-address.sh radis.example.com          # switch to a domain name (best for a dynamic IP)
#   bash set-address.sh 137.23.38.11               # switch to a fixed IP
#   bash set-address.sh radis.example.com --https  # the console is served over HTTPS (reverse proxy)
#   bash set-address.sh --show                     # just print the current address
#
# Run it in the RADIS folder on the server. It rewrites PUBLIC_BASE_URL, MQTT_PUBLIC_HOST and CORS_ORIGINS in
# .env, keeps a timestamped backup, and restarts the stack so the change takes effect. It does NOT touch secrets.
#
# After a change:
#   * encrypted agents: add the new name/IP to the broker certificate -> bash agent-tls.sh enable <new address>
#   * agents installed against the OLD address: if that was a domain, nothing to do (they follow DNS). If it was
#     an IP, they must be re-pointed (reinstall, or they reach the server another way) - which is why a domain is
#     better for an address that changes.
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || exit 1
log()  { printf ">> %s\n" "$*"; }
warn() { printf "   !  %s\n" "$*"; }
die()  { printf "\nERROR: %s\n" "$*" >&2; exit 1; }
[ -f .env ] || die "no .env in $(pwd) - run this in the RADIS folder"

get() { grep -E "^$1=" .env | tail -1 | cut -d= -f2- | tr -d '\r'; }
put() { if grep -qE "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else printf '%s=%s\n' "$1" "$2" >> .env; fi; }
host_of() { printf '%s' "$1" | sed -E -e 's#^[a-zA-Z]+://##' -e 's#/.*$##' -e 's#^\[([^]]+)\]#\1#' -e 's#:[0-9]+$##'; }
is_ip() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || [[ "$1" == *:* ]]; }
valid_domain() { [[ "$1" =~ ^([A-Za-z0-9](-?[A-Za-z0-9])*\.)+[A-Za-z]{2,}$ ]]; }

ADDR=""; SCHEME="http"; PORT="8000"; YES=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --https) SCHEME="https"; shift;;
        --http)  SCHEME="http"; shift;;
        --port)  PORT="${2:-}"; shift 2;;
        --yes|-y) YES=1; shift;;
        --show)
            echo "address:          $(get SERVER_ADDRESS) ($(get SERVER_ADDRESS_KIND))"
            echo "console (API):    $(get PUBLIC_BASE_URL)"
            echo "agents connect to: $(get MQTT_PUBLIC_HOST)"
            [ -n "$(get DDNS_DOMAIN)" ] && echo "DDNS domain:      $(get DDNS_DOMAIN)"
            exit 0;;
        -h|--help) sed -n '2,20p' "$0"; exit 0;;
        --*) die "unknown option $1";;
        *) [[ -z "$ADDR" ]] && ADDR="$1" || die "unexpected argument $1"; shift;;
    esac
done
[ -n "$ADDR" ] || die "give the new address: bash set-address.sh <domain-or-ip>"
[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "--port must be 1-65535"

ADDR="$(host_of "$ADDR")"
if is_ip "$ADDR"; then KIND="ip"; else valid_domain "$ADDR" || die "'$ADDR' is not a valid domain name or IP"; KIND="domain"; fi
[ "$SCHEME" = https ] && [ "$KIND" != domain ] && die "--https needs a DOMAIN (Let's Encrypt cannot certify a bare IP)."
if [ "$SCHEME" = https ]; then [ "$PORT" = 8000 ] && BASE="https://$ADDR" || BASE="https://$ADDR:$PORT"; else BASE="http://$ADDR:$PORT"; fi

OLD="$(get SERVER_ADDRESS)"; OLD_KIND="$(get SERVER_ADDRESS_KIND)"
echo "  old: ${OLD:-<unset>} (${OLD_KIND:-?})"
echo "  new: $ADDR ($KIND)    console: $BASE"
if [ "$YES" != 1 ]; then
    printf "Apply this change and restart the stack? [y/N] "
    read -r ans; case "$ans" in y|Y|yes|YES) ;; *) die "cancelled - nothing changed";; esac
fi

cp -p .env ".env.before-set-address.$(date +%Y%m%d-%H%M%S)"
put SERVER_ADDRESS "$ADDR"
put SERVER_ADDRESS_KIND "$KIND"
put MQTT_PUBLIC_HOST "$ADDR"
put PUBLIC_BASE_URL "$BASE"
put CORS_ORIGINS "$BASE"
[ "$KIND" = domain ] && put DDNS_DOMAIN "$ADDR"
# v9.35.0: turn the Caddy HTTPS proxy (profile "https") on or off to match --https/--http
if [ "$SCHEME" = https ]; then
    put COMPOSE_PROFILES https
    log "HTTPS on: Caddy serves 443 for ${ADDR} (open ports 80 and 443; it fetches a Let's Encrypt cert)."
else
    sed -i '/^COMPOSE_PROFILES=https/d' .env 2>/dev/null || true
    docker rm -f radis-caddy >/dev/null 2>&1 || true
fi
log "updated .env"

if command -v docker >/dev/null 2>&1; then
    log "restarting the stack so the new address takes effect"
    docker rm -f sentinel-mqtt-init >/dev/null 2>&1 || true   # v9.35.9: stale one-shot init would block the up
    docker compose up -d || die "docker compose failed - .env was changed; your old file is .env.before-set-address.*"
    [ "$SCHEME" = https ] && { log "waiting for Caddy to obtain the certificate (needs ports 80+443 reachable from the internet)..."; sleep 3; docker logs --tail=8 radis-caddy 2>&1 | sed 's/^/     caddy: /' || true; }
else
    warn "docker not found - run 'docker compose up -d' yourself to apply the change"
fi

echo
log "Address changed to $ADDR."
if [ -f src/infra/certs/tls-listener.conf ]; then
    echo "   Encrypted agents are on. Add the new address to the certificate:  bash agent-tls.sh enable $ADDR"
fi
if [ "$KIND" = domain ]; then
    echo "   Point DNS for $ADDR at this server. For a dynamic IP:  bash ddns-update.sh install"
    if [ "$OLD_KIND" = domain ]; then echo "   Agents that used the old domain keep working through DNS."; fi
else
    echo "   Agents installed against the old address may need to be re-pointed. A domain avoids this."
fi
exit 0
