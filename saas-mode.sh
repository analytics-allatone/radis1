#!/usr/bin/env bash
# RADIS 9.17.0 - choose how this installation runs: on-premises (one company) or SaaS (many customer accounts).
#
#   bash saas-mode.sh status
#   bash saas-mode.sh enable  http://YOUR-ADDRESS:8000  [places]     # SaaS multi-account; places = customers at a time (default 20)
#   bash saas-mode.sh disable                                        # back to on-premises
#
# Run it in the RADIS folder on the RADIS server (Linux, bash). A new installation is on-premises until you run
# "enable". Nothing of an existing installation is changed by "enable": your own RADIS keeps its database, users
# and agents and becomes the operator's RADIS, with the page Administration -> Customer accounts.
#
# What "enable" writes to .env (existing values are kept):
#   DEPLOY_MODE=saas            the sign-up pages, the trial clock and the accounts page are switched on
#   PUBLIC_BASE_URL=...         the address customers and their agents use (the address you pass)
#   SAAS_MQTT_SECRET=...        generated once; the customers' brokers get their passwords from it. Keep it.
#   SAAS_MAX_ACCOUNTS=20        customer RADIS at the same time (each needs about 0.3 - 0.5 GB of memory)
#   SAAS_MQTT_PORT_BASE=21000   agents of customer place N connect to port 21000 + N
#   SAAS_MQTT_PORTS=21001-21020 the port range docker publishes - OPEN IT IN YOUR FIREWALL (TCP)
# "disable" sets DEPLOY_MODE=onprem and stops the customers' brokers. It deletes nothing: customer databases and
# accounts stay as they are and run again after "enable". While disabled, customers cannot sign in.
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || exit 1
say() { printf '\n== %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
[ -f .env ] || die "no .env in $(pwd) - run this in the RADIS folder"
get() { grep -E "^$1=" .env | tail -1 | cut -d= -f2-; }
put() { # put KEY VALUE [keep]  - with "keep" an existing non-empty value stays
  local cur; cur="$(get "$1")"
  if [ -n "$cur" ] && [ "${3:-}" = keep ]; then return 0; fi
  if grep -qE "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else printf '%s=%s\n' "$1" "$2" >> .env; fi
}
case "${1:-status}" in
  status)
    echo "mode:        $(get DEPLOY_MODE | grep . || echo onprem)"
    echo "address:     $(get PUBLIC_BASE_URL | grep . || echo '(not set)')"
    echo "places:      $(get SAAS_MAX_ACCOUNTS | grep . || echo 20)"
    echo "agent ports: $(get SAAS_MQTT_PORTS | grep . || echo 21001-21020)"
    docker ps --format '{{.Names}}  {{.Status}}' 2>/dev/null | grep -E '^(sentinel|radis-tenant-mqtt) ' || true
    ;;
  enable)
    URL="${2:-}"; N="${3:-$(get SAAS_MAX_ACCOUNTS)}"; N="${N:-20}"
    [[ "$URL" =~ ^https?://[^/]+$ ]] || die "give the address customers use, without a path: bash saas-mode.sh enable http://80.225.239.163:8000"
    [[ "$N" =~ ^[0-9]+$ ]] && [ "$N" -ge 1 ] && [ "$N" -le 200 ] || die "places is a number from 1 to 200"
    cp -p .env ".env.before-saas.$(date +%Y%m%d-%H%M%S)"
    BASE="$(get SAAS_MQTT_PORT_BASE)"; BASE="${BASE:-21000}"
    put DEPLOY_MODE saas
    put PUBLIC_BASE_URL "$URL"
    put SAAS_MQTT_SECRET "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" keep
    put SAAS_MAX_ACCOUNTS "$N"
    put SAAS_MQTT_PORT_BASE "$BASE"
    put SAAS_MQTT_PORTS "$((BASE + 1))-$((BASE + N))"
    say "starting the customers' brokers and restarting RADIS"
    WAF=""; docker ps -a --format '{{.Names}}' | grep -qx sentinel-waf && WAF="--profile waf"
    docker compose $WAF --profile saas up -d || die "docker compose failed - nothing else was changed; your previous .env is saved next to .env"
    say "SaaS mode is on"
    echo "  sign-up page:      $URL/app/trial"
    echo "  accounts page:     $URL/app/accounts   (sign in as a super admin of this RADIS)"
    echo "  OPEN IN FIREWALL:  TCP $((BASE + 1))-$((BASE + N))   (agents of the customers)"
    echo "  next: Administration -> Customer accounts -> Sign-up settings: enter the agreement text and the price."
    echo "        Sign-up stays closed until the agreement text is saved."
    ;;
  disable)
    cp -p .env ".env.before-onprem.$(date +%Y%m%d-%H%M%S)"
    put DEPLOY_MODE onprem
    say "restarting RADIS on-premises and stopping the customers' brokers"
    docker compose up -d sentinel-api || die "docker compose failed"
    docker compose --profile saas stop radis-tenant-mqtt >/dev/null 2>&1 || true
    say "on-premises mode. Customer accounts and their databases were not touched."
    ;;
  *) sed -n 2,7p "$0"; exit 1;;
esac
